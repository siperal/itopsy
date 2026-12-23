// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package itopsy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"siperal.com/itopsy/collector/pkg/term"
	"siperal.com/itopsy/collector/pkg/tools"
)

// The agent keeps a record of what it installed in <bin>/tools.json so it
// can skip unchanged files and report versions to the hub.
const toolsRecordFile = "tools.json"

type toolRecord struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Built   string `json:"built,omitempty"`
}

func loadToolRecord() map[string]toolRecord {
	rec := map[string]toolRecord{}
	raw, err := os.ReadFile(filepath.Join(term.BinDir, toolsRecordFile))
	if err == nil {
		_ = json.Unmarshal(raw, &rec)
	}
	return rec
}

func saveToolRecord(rec map[string]toolRecord) {
	raw, _ := json.MarshalIndent(rec, "", "  ")
	_ = os.WriteFile(filepath.Join(term.BinDir, toolsRecordFile), raw, 0o644)
}

// toolsHeader lists installed tool versions for the hub ("syft=v1.2.3 ...").
func toolsHeader() string {
	rec := loadToolRecord()
	names := make([]string, 0, len(rec))
	for n := range rec {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		v := rec[n].Version
		if rec[n].Built != "" {
			v = strings.SplitN(rec[n].Built, "T", 2)[0]
		}
		if v != "" && !strings.ContainsAny(v, " =") {
			parts = append(parts, n+"="+v)
		}
	}
	return strings.Join(parts, " ")
}

type manifestEntry struct {
	Name    string     `json:"name"`
	Kind    tools.Kind `json:"kind"`
	Version string     `json:"version"`
	Built   string     `json:"built"`
	File    string     `json:"file"`
	SHA256  string     `json:"sha256"`
	Size    int64      `json:"size"`
	URL     string     `json:"url"`
}

// PrepareTools makes sure the programs this round needs are present: it
// pulls them from the hub (tools.sync) and installs OS packages such as nmap
// (tools.system). Failures are logged, never fatal: whatever is already
// installed keeps working and a missing tool only disables its collector.
func PrepareTools(ctx context.Context) {
	if err := os.MkdirAll(term.BinDir, 0o755); err != nil {
		slog.Warn("cannot create bin dir", "dir", term.BinDir, "error", err)
		return
	}
	if cfg.Server.Url != "" && cfg.Tools.Sync {
		if err := syncFromHub(ctx); err != nil {
			slog.Warn("tool sync with the hub failed; using the tools already installed", "error", err)
		}
	}
	useHubGrypeDB()

	if isCollectAllowed("nmap") && !term.Available("nmap") && cfg.Tools.System {
		if err := tools.InstallNmap(ctx); err != nil {
			slog.Warn("nmap is missing and could not be installed", "error", err)
		} else {
			slog.Info("nmap installed from the OS package repository")
		}
	}
}

func syncFromHub(ctx context.Context) error {
	base := strings.TrimRight(cfg.Server.Url, "/")
	platform := tools.CurrentPlatform()
	var m struct {
		Tools []manifestEntry `json:"tools"`
	}
	if err := hubGetJSON(ctx, base+"/api/v1/tools/manifest?platform="+url.QueryEscape(platform), &m); err != nil {
		return err
	}
	// Programs before data: importing the grype DB needs the grype binary.
	sort.SliceStable(m.Tools, func(i, j int) bool { return m.Tools[i].Kind == tools.KindBinary && m.Tools[j].Kind != tools.KindBinary })

	rec := loadToolRecord()
	defer saveToolRecord(rec)
	for _, e := range m.Tools {
		t, ok := tools.Lookup(e.Name)
		if !ok || !isCollectAllowed(t.Collect) {
			continue
		}
		if !slices.Contains(t.Files(), e.File) || !strings.HasPrefix(e.URL, "/api/v1/tools/files/") {
			slog.Warn("ignoring unexpected tool entry from the hub", "tool", e.Name, "file", e.File)
			continue
		}
		var err error
		switch e.Kind {
		case tools.KindBinary:
			err = syncBinary(ctx, base, e)
		case tools.KindData:
			if _, err := os.Stat(grypeDBDir()); err == nil && rec[e.Name].SHA256 == e.SHA256 {
				continue
			}
			err = syncGrypeDB(ctx, base, e)
		default:
			continue
		}
		if err != nil {
			slog.Warn("tool update failed", "tool", e.Name, "error", err)
			continue
		}
		rec[e.Name] = toolRecord{Version: e.Version, SHA256: e.SHA256, Built: e.Built}
	}
	return nil
}

func syncBinary(ctx context.Context, base string, e manifestEntry) error {
	dst := filepath.Join(term.BinDir, e.File)
	if sum, _, err := tools.HashFile(dst); err == nil && sum == e.SHA256 {
		return nil
	}
	slog.Info("downloading tool from the hub", "tool", e.Name, "version", e.Version, "bytes", e.Size)
	if err := hubDownload(ctx, base+e.URL, dst, e.SHA256); err != nil {
		return err
	}
	if !strings.HasSuffix(e.File, ".bat") {
		if err := os.Chmod(dst, 0o755); err != nil {
			return err
		}
	}
	slog.Info("tool installed", "tool", e.Name, "path", dst)
	return nil
}

// grypeDBDir is where the agent keeps the database it got from the hub.
func grypeDBDir() string {
	abs, err := filepath.Abs(filepath.Join(term.BinDir, "grype-db"))
	if err != nil {
		return filepath.Join(term.BinDir, "grype-db")
	}
	return abs
}

func syncGrypeDB(ctx context.Context, base string, e manifestEntry) error {
	grype, err := term.Resolve("grype")
	if err != nil {
		return err
	}
	archive := filepath.Join(term.BinDir, e.File)
	slog.Info("downloading the grype vulnerability database from the hub", "built", e.Built, "bytes", e.Size)
	if err := hubDownload(ctx, base+e.URL, archive, e.SHA256); err != nil {
		return err
	}
	defer os.Remove(archive)
	return importGrypeDB(ctx, grype, archive)
}

func importGrypeDB(ctx context.Context, grype, archive string) error {
	cmd := exec.CommandContext(ctx, grype, "db", "import", archive)
	cmd.Env = append(os.Environ(), "GRYPE_DB_CACHE_DIR="+grypeDBDir())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("grype db import: %w: %s", err, strings.TrimSpace(string(out)))
	}
	slog.Info("grype vulnerability database imported", "dir", grypeDBDir())
	return nil
}

// useHubGrypeDB points grype at the database the hub provided and stops it
// from trying to reach the internet. The UI shows the database age, so
// operators know when to refresh it.
func useHubGrypeDB() {
	r, ok := loadToolRecord()[tools.GrypeDB]
	if !ok {
		return
	}
	if _, err := os.Stat(grypeDBDir()); err != nil {
		return
	}
	os.Setenv("GRYPE_DB_CACHE_DIR", grypeDBDir())
	os.Setenv("GRYPE_DB_AUTO_UPDATE", "false")
	os.Setenv("GRYPE_DB_VALIDATE_AGE", "false")
	if built, err := time.Parse(time.RFC3339, r.Built); err == nil && time.Since(built) > 7*24*time.Hour {
		slog.Warn("the grype vulnerability database is more than a week old; refresh it on the hub's Tools page", "built", r.Built)
	}
}

func hubGetJSON(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	req.Header.Set("X-Itopsy-Agent-Version", Version)
	resp, err := hubClient(time.Minute).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("hub answered %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// hubDownload fetches u into dst and verifies its SHA-256 before the file
// replaces dst. A file that fails verification is never left behind.
func hubDownload(ctx context.Context, u, dst, want string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Server.Token)
	resp, err := hubClient(time.Hour).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hub answered %s", resp.Status)
	}
	tmp := dst + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, want) {
			err = fmt.Errorf("checksum mismatch: hub manifest %s, downloaded %s", want, got)
		}
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// ---------------------------------------------------------------------------
// Standalone command: itopsy-collector tools list|install
// ---------------------------------------------------------------------------

// ToolsCommand runs `itopsy-collector tools ...` for agents without a hub
// (or with direct internet access). It downloads from the vendors with the
// same catalog and checks as the hub.
func ToolsCommand(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		fmt.Printf("%-10s %-8s %-10s %s\n", "TOOL", "KIND", "STATUS", "HOMEPAGE")
		for _, t := range tools.Catalog {
			status := "missing"
			if t.Kind == tools.KindData {
				status = "-"
				if _, ok := loadToolRecord()[t.Name]; ok {
					status = "installed"
				}
			}
			for _, f := range t.Files() {
				if term.Available(f) {
					status = "installed"
				}
			}
			if t.Kind == tools.KindSystem && term.Available(t.Name) {
				status = "installed"
			}
			fmt.Printf("%-10s %-8s %-10s %s\n", t.Name, t.Kind, status, t.Homepage)
		}
		return nil
	}
	if args[0] != "install" {
		return fmt.Errorf("usage: itopsy-collector tools [list | install [--version TAG] [TOOL...]]")
	}
	args = args[1:]
	version := ""
	if len(args) >= 2 && args[0] == "--version" {
		version, args = args[1], args[2:]
	}
	if len(args) == 0 {
		args = []string{"syft", "grype", "nmap"}
	}
	if version != "" && len(args) != 1 {
		return errors.New("--version applies to a single tool")
	}
	if err := os.MkdirAll(term.BinDir, 0o755); err != nil {
		return err
	}
	f := tools.NewFetcher("itopsy-collector/" + Version)
	rec := loadToolRecord()
	defer saveToolRecord(rec)
	platform := tools.CurrentPlatform()
	var failed []string
	for _, name := range args {
		t, ok := tools.Lookup(name)
		if !ok {
			return fmt.Errorf("unknown tool %q (see: itopsy-collector tools list)", name)
		}
		var err error
		switch t.Kind {
		case tools.KindSystem:
			if term.Available(t.Name) {
				fmt.Printf("%s: already installed\n", t.Name)
				continue
			}
			err = tools.InstallNmap(ctx)
		case tools.KindData:
			var res []tools.Result
			if res, err = f.Fetch(ctx, t, "", nil, func(string) string { return term.BinDir }); err == nil {
				var grype string
				if grype, err = term.Resolve("grype"); err == nil {
					err = importGrypeDB(ctx, grype, res[0].Path)
				}
				os.Remove(res[0].Path)
				if err == nil {
					rec[t.Name] = toolRecord{Version: res[0].Version, SHA256: res[0].SHA256, Built: res[0].Built}
				}
			}
		default:
			var res []tools.Result
			if res, err = f.Fetch(ctx, t, version, []string{platform}, func(string) string { return term.BinDir }); err == nil {
				rec[t.Name] = toolRecord{Version: res[0].Version, SHA256: res[0].SHA256}
				check := "vendor checksum verified"
				if !res[0].Verified {
					check = "no vendor checksum published, sha256 " + res[0].SHA256
				}
				fmt.Printf("%s %s installed to %s (%s)\n", t.Name, res[0].Version, res[0].Path, check)
			}
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", t.Name, err)
			failed = append(failed, t.Name)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("failed: %s", strings.Join(failed, ", "))
	}
	return nil
}
