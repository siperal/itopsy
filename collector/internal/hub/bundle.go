// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxFileBytes   = 1 << 30 // 1 GiB per file inside a bundle
	maxBundleBytes = 4 << 30 // 4 GiB per bundle once extracted
	maxBundleFiles = 10_000
)

// budget bounds what one archive may write, so a small compressed upload
// cannot fill the disk.
type budget struct {
	files int
	bytes int64
}

func newBudget() *budget { return &budget{files: maxBundleFiles, bytes: maxBundleBytes} }

func (b *budget) write(dst string, r io.Reader) error {
	if b.files <= 0 {
		return errors.New("archive contains too many files")
	}
	b.files--
	n, err := writeLimited(dst, io.LimitReader(r, b.bytes+1))
	if err != nil {
		return err
	}
	if n > b.bytes {
		return errors.New("archive is too large when extracted")
	}
	b.bytes -= n
	return nil
}

// allowedName accepts only the files the ingester knows, so an uploaded
// archive can never write anywhere else.
func allowedName(name string) (string, bool) {
	name = path.Clean(strings.TrimPrefix(strings.ReplaceAll(name, "\\", "/"), "./"))
	if strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
		return "", false
	}
	switch name {
	case "host.json", "nmap.json", "nmap.xml", "cyclonedx.json", "spdx.json", "grype.json", "vex.json", "peass.log":
		return name, true
	}
	if dir, file := path.Split(name); (dir == "ad/" || dir == "opengraph/" || dir == "azure/" || dir == "aws/" || dir == "azurerm/" || dir == "gcp/") && strings.HasSuffix(strings.ToLower(file), ".json") && !strings.Contains(file, "/") {
		return name, true
	}
	return "", false
}

func writeLimited(dst string, r io.Reader) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, io.LimitReader(r, maxFileBytes+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return n, err
	}
	if n > maxFileBytes {
		return n, fmt.Errorf("file exceeds %d bytes", maxFileBytes)
	}
	return n, nil
}

// extractTarGz unpacks an agent bundle into dir.
func extractTarGz(r io.Reader, dir string) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("bundle is not gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	left := newBudget()
	n := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return n, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		name, ok := allowedName(hdr.Name)
		if !ok {
			continue
		}
		if err := left.write(filepath.Join(dir, filepath.FromSlash(name)), tr); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// extractADZip unpacks a SharpHound / RustHound zip into dir/ad.
func extractADZip(raw []byte, dir string) (int, error) {
	return extractJSONZip(raw, filepath.Join(dir, "ad"), false)
}

// extractJSONZip writes the .json members of a zip into dir, flattened.
// numbered prefixes each name with its position, so members with the same
// name in different folders do not overwrite each other.
func extractJSONZip(raw []byte, dir string, numbered bool) (int, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return 0, err
	}
	left := newBudget()
	n := 0
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		base := path.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if numbered {
			base = fmt.Sprintf("%04d-%s", n, base)
		}
		rc, err := f.Open()
		if err != nil {
			return n, err
		}
		err = left.write(filepath.Join(dir, base), rc)
		rc.Close()
		if err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
