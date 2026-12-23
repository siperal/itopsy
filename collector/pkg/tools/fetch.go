// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package tools

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxDownload = 2 << 30   // 2 GiB: the grype database is ~250 MB today
	maxBinary   = 512 << 20 // 512 MiB for a single extracted program
	maxSmall    = 1 << 20   // checksum files and indexes
)

// Fetcher downloads tools from their vendors' official release locations.
// Only URLs built from the catalog are ever requested.
type Fetcher struct {
	Client    *http.Client
	UserAgent string
	// GitHub is the base URL of GitHub releases (overridable in tests).
	GitHub string
	// GrypeDBIndex is the URL of the grype database index.
	GrypeDBIndex string
}

// NewFetcher returns a Fetcher with sane timeouts. The default transport
// honours HTTPS_PROXY / NO_PROXY.
func NewFetcher(userAgent string) *Fetcher {
	return &Fetcher{
		Client:       &http.Client{Timeout: 30 * time.Minute},
		UserAgent:    userAgent,
		GitHub:       "https://github.com",
		GrypeDBIndex: "https://grype.anchore.io/databases/v6/latest.json",
	}
}

// Result describes one installed file.
type Result struct {
	Platform string `json:"platform"`
	File     string `json:"file"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	// Verified is true when the download matched a checksum the vendor
	// published (false for vendors that publish none, and for uploads
	// without a checksum).
	Verified bool   `json:"verified"`
	Version  string `json:"version"`
	// Built is the build time of data files (grype DB), RFC 3339.
	Built string `json:"built,omitempty"`
	// Path is where the file was written (not serialised).
	Path string `json:"-"`
}

// grypeIndex is https://grype.anchore.io/databases/v6/latest.json.
type grypeIndex struct {
	Status        string `json:"status"`
	SchemaVersion string `json:"schemaVersion"`
	Built         string `json:"built"`
	Path          string `json:"path"`
	Checksum      string `json:"checksum"`
}

func (f *Fetcher) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp, nil
}

func (f *Fetcher) getSmall(ctx context.Context, url string) ([]byte, error) {
	resp, err := f.get(ctx, url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, maxSmall))
}

// Latest returns the newest release tag of a GitHub-hosted tool, using the
// /releases/latest redirect (no API token or rate limit involved).
func (f *Fetcher) Latest(ctx context.Context, t Tool) (string, error) {
	if t.Repo == "" {
		return "", fmt.Errorf("%s has no release repository", t.Name)
	}
	resp, err := f.get(ctx, f.GitHub+"/"+t.Repo+"/releases/latest")
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	p := resp.Request.URL.Path
	i := strings.LastIndex(p, "/tag/")
	if i < 0 {
		return "", fmt.Errorf("%s: cannot find the latest release (ended at %s)", t.Name, resp.Request.URL)
	}
	tag := p[i+len("/tag/"):]
	if err := ValidVersion(tag); err != nil {
		return "", err
	}
	return tag, nil
}

// Fetch downloads tool t at tag for the given platforms. dst returns the
// directory a platform's file is written to. An empty tag means the latest
// release. Data tools (grype DB) ignore tag and platforms.
func (f *Fetcher) Fetch(ctx context.Context, t Tool, tag string, platforms []string, dst func(platform string) string) ([]Result, error) {
	switch t.Kind {
	case KindData:
		r, err := f.fetchGrypeDB(ctx, dst(AnyPlatform))
		if err != nil {
			return nil, err
		}
		return []Result{r}, nil
	case KindSystem:
		return nil, fmt.Errorf("%s is installed from the OS package repository on each agent", t.Name)
	}

	if tag == "" {
		var err error
		if tag, err = f.Latest(ctx, t); err != nil {
			return nil, err
		}
	} else if err := ValidVersion(tag); err != nil {
		return nil, err
	}
	if len(platforms) == 0 {
		platforms = t.PlatformList()
	}

	tmp, err := os.MkdirTemp("", "itopsy-tool-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	base := f.GitHub + "/" + t.Repo + "/releases/download/" + tag + "/"
	var sums map[string]string
	if t.Checksum == ChecksumList {
		raw, err := f.getSmall(ctx, base+expand(t.ChecksumsName, tag))
		if err != nil {
			return nil, fmt.Errorf("%s: checksums: %w", t.Name, err)
		}
		sums = ParseChecksums(raw)
	}

	type dl struct {
		path     string
		verified bool
	}
	cache := map[string]dl{} // assets shared by several platforms are fetched once
	var out []Result
	for _, p := range platforms {
		a, ok := t.AssetFor(p)
		if !ok {
			return nil, fmt.Errorf("%s is not available for %s", t.Name, p)
		}
		name := a.assetName(tag)
		d, ok := cache[name]
		if !ok {
			local := filepath.Join(tmp, name)
			got, err := f.download(ctx, base+name, local)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", t.Name, err)
			}
			want := ""
			switch t.Checksum {
			case ChecksumList:
				if want = sums[name]; want == "" {
					return nil, fmt.Errorf("%s: %s is not listed in the vendor checksums", t.Name, name)
				}
			case ChecksumSidecar:
				raw, err := f.getSmall(ctx, base+name+".sha256")
				if err != nil {
					return nil, fmt.Errorf("%s: checksum: %w", t.Name, err)
				}
				if want = firstHash(raw); want == "" {
					return nil, fmt.Errorf("%s: unreadable checksum file for %s", t.Name, name)
				}
			}
			if want != "" && !strings.EqualFold(want, got) {
				return nil, fmt.Errorf("%s: checksum mismatch for %s: vendor %s, downloaded %s", t.Name, name, want, got)
			}
			d = dl{path: local, verified: want != ""}
			cache[name] = d
		}
		dir := dst(p)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		target := filepath.Join(dir, a.File)
		sum, size, err := Extract(a, d.path, target)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", t.Name, name, err)
		}
		out = append(out, Result{Platform: p, File: a.File, SHA256: sum, Size: size, Verified: d.verified, Version: tag, Path: target})
	}
	return out, nil
}

func (f *Fetcher) fetchGrypeDB(ctx context.Context, dir string) (Result, error) {
	raw, err := f.getSmall(ctx, f.GrypeDBIndex)
	if err != nil {
		return Result{}, fmt.Errorf("grype db index: %w", err)
	}
	var idx grypeIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return Result{}, fmt.Errorf("grype db index: %w", err)
	}
	if idx.Path == "" || strings.Contains(idx.Path, "..") || strings.ContainsAny(idx.Path, "/\\?#") {
		return Result{}, fmt.Errorf("grype db index: unexpected archive path %q", idx.Path)
	}
	want := strings.TrimPrefix(idx.Checksum, "sha256:")
	if want == "" || want == idx.Checksum {
		return Result{}, fmt.Errorf("grype db index: no sha256 checksum")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Result{}, err
	}
	url := f.GrypeDBIndex[:strings.LastIndex(f.GrypeDBIndex, "/")+1] + idx.Path
	target := filepath.Join(dir, "grype-db.tar.zst")
	tmp := target + ".part"
	got, err := f.download(ctx, url, tmp)
	if err != nil {
		os.Remove(tmp)
		return Result{}, fmt.Errorf("grype db: %w", err)
	}
	if !strings.EqualFold(got, want) {
		os.Remove(tmp)
		return Result{}, fmt.Errorf("grype db: checksum mismatch: index %s, downloaded %s", want, got)
	}
	if err := os.Rename(tmp, target); err != nil {
		return Result{}, err
	}
	st, _ := os.Stat(target)
	return Result{
		Platform: AnyPlatform, File: "grype-db.tar.zst", SHA256: got, Size: st.Size(), Verified: true,
		Version: idx.SchemaVersion, Built: idx.Built, Path: target,
	}, nil
}

// download writes url to local and returns its SHA-256.
func (f *Fetcher) download(ctx context.Context, url, local string) (string, error) {
	resp, err := f.get(ctx, url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	out, err := os.OpenFile(local, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(resp.Body, maxDownload+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if n > maxDownload {
		return "", fmt.Errorf("%s is larger than %d bytes", url, maxDownload)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Extract installs asset a from the downloaded (or uploaded) file src as
// dst and returns the SHA-256 and size of the installed file. It is used for
// vendor downloads and for files an operator uploads in an air-gapped setup.
func Extract(a Asset, src, dst string) (string, int64, error) {
	tmp := dst + ".part"
	defer os.Remove(tmp)

	var err error
	switch a.Format {
	case FormatRaw:
		err = copyFile(src, tmp, maxDownload)
	case FormatTarGz:
		err = extractTarGz(src, a.Member, tmp)
	case FormatZip:
		err = extractZip(src, a.Member, tmp)
	default:
		err = fmt.Errorf("unknown format %q", a.Format)
	}
	if err != nil {
		return "", 0, err
	}
	if a.Format != FormatRaw || strings.HasSuffix(a.File, ".sh") {
		if err := os.Chmod(tmp, 0o755); err != nil {
			return "", 0, err
		}
	}
	sum, size, err := HashFile(tmp)
	if err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", 0, err
	}
	return sum, size, nil
}

func copyFile(src, dst string, limit int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return writeFrom(in, dst, limit)
}

func writeFrom(r io.Reader, dst string, limit int64) error {
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(r, limit+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("file is larger than %d bytes", limit)
	}
	return nil
}

func extractTarGz(src, member, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("not a gzip archive: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%s not found in archive", member)
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && path.Base(hdr.Name) == member {
			return writeFrom(tr, dst, maxBinary)
		}
	}
}

func extractZip(src, member, dst string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return fmt.Errorf("not a zip archive: %w", err)
	}
	defer zr.Close()
	for _, zf := range zr.File {
		if zf.FileInfo().Mode().IsRegular() && path.Base(strings.ReplaceAll(zf.Name, "\\", "/")) == member {
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			return writeFrom(rc, dst, maxBinary)
		}
	}
	return fmt.Errorf("%s not found in archive", member)
}

// HashFile returns the SHA-256 and size of a file.
func HashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ParseChecksums reads "<sha256>  <name>" lines (sha256sum format).
func ParseChecksums(raw []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && isHex64(fields[0]) {
			out[strings.TrimPrefix(fields[len(fields)-1], "*")] = strings.ToLower(fields[0])
		}
	}
	return out
}

func firstHash(raw []byte) string {
	for _, f := range strings.Fields(string(raw)) {
		if isHex64(f) {
			return strings.ToLower(f)
		}
	}
	return ""
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
