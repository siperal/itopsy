// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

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
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"siperal.com/itopsy/collector/pkg/tools"
)

// The hub keeps the third-party tools agents need. An operator installs a
// tool from the UI (the hub downloads and verifies the vendor release) or
// uploads the vendor file by hand in an air-gapped network. Agents fetch
// the manifest for their platform and download what changed.
//
// Layout: <data>/tools/state.json and <data>/tools/<name>/<os_arch>/<file>.

// ToolState is what the hub holds for one catalog tool.
type ToolState struct {
	Name    string         `json:"name"`
	Status  string         `json:"status"` // installing | ready | error
	Error   string         `json:"error,omitempty"`
	Source  string         `json:"source,omitempty"` // download | upload
	Version string         `json:"version,omitempty"`
	Updated time.Time      `json:"updated"`
	Files   []tools.Result `json:"files"`
}

type toolStore struct {
	mu    sync.Mutex
	dir   string
	state map[string]*ToolState
}

func openToolStore(dataDir string) (*toolStore, error) {
	ts := &toolStore{dir: filepath.Join(dataDir, "tools"), state: map[string]*ToolState{}}
	if err := os.MkdirAll(ts.dir, 0o750); err != nil {
		return nil, err
	}
	removeLeftovers(filepath.Join(ts.dir, ".staging-*"))
	removeLeftovers(filepath.Join(ts.dir, ".upload-*"))
	raw, err := os.ReadFile(filepath.Join(ts.dir, "state.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &ts.state); err != nil {
			return nil, fmt.Errorf("tools/state.json: %w", err)
		}
		for _, st := range ts.state {
			if st.Status == "installing" {
				st.Status, st.Error = "error", "interrupted by hub restart"
			}
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	return ts, nil
}

func platformDir(p string) string { return strings.ReplaceAll(p, "/", "_") }

func (ts *toolStore) fileDir(name, platform string) string {
	return filepath.Join(ts.dir, name, platformDir(platform))
}

func (ts *toolStore) saveLocked() {
	raw, err := json.MarshalIndent(ts.state, "", "  ")
	if err != nil {
		return
	}
	if err := writeState(filepath.Join(ts.dir, "state.json"), raw); err != nil {
		slog.Error("cannot save the tool state", "error", err)
	}
}

func (ts *toolStore) snapshot() map[string]ToolState {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make(map[string]ToolState, len(ts.state))
	for k, v := range ts.state {
		c := *v
		c.Files = append([]tools.Result(nil), v.Files...)
		out[k] = c
	}
	return out
}

// begin marks a tool as installing; it fails if an install already runs.
func (ts *toolStore) begin(name string) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	st, ok := ts.state[name]
	if !ok {
		st = &ToolState{Name: name}
		ts.state[name] = st
	}
	if st.Status == "installing" {
		return errors.New("an installation of this tool is already running")
	}
	st.Status, st.Error = "installing", ""
	st.Updated = time.Now().UTC()
	ts.saveLocked()
	return nil
}

func (ts *toolStore) fail(name string, err error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	st := ts.state[name]
	if st == nil {
		return
	}
	// Files from an earlier install are still valid and keep being served.
	st.Status, st.Error = "error", err.Error()
	if len(st.Files) > 0 {
		st.Status = "ready"
		st.Error = "last update failed: " + err.Error()
	}
	st.Updated = time.Now().UTC()
	ts.saveLocked()
}

// commit records installed files, replacing earlier files of the same platforms.
func (ts *toolStore) commit(name, source, version string, res []tools.Result) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	st := ts.state[name]
	if st == nil {
		st = &ToolState{Name: name}
		ts.state[name] = st
	}
	replaced := map[string]bool{}
	for _, r := range res {
		replaced[r.Platform] = true
	}
	files := res
	for _, f := range st.Files {
		if !replaced[f.Platform] {
			files = append(files, f)
		}
	}
	st.Files, st.Status, st.Error, st.Source, st.Version = files, "ready", "", source, version
	st.Updated = time.Now().UTC()
	ts.saveLocked()
}

func (ts *toolStore) remove(name string) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if st, ok := ts.state[name]; ok && st.Status == "installing" {
		return errors.New("wait for the running installation to finish")
	}
	delete(ts.state, name)
	ts.saveLocked()
	return os.RemoveAll(filepath.Join(ts.dir, name))
}

// file returns the stored file of a tool for a platform, if any.
func (ts *toolStore) file(name, platform, file string) (tools.Result, bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	st, ok := ts.state[name]
	if !ok {
		return tools.Result{}, false
	}
	for _, f := range st.Files {
		if f.Platform == platform && f.File == file {
			return f, true
		}
	}
	return tools.Result{}, false
}

// ---------------------------------------------------------------------------
// HTTP handlers
// ---------------------------------------------------------------------------

type catalogEntry struct {
	tools.Tool
	Platforms []string `json:"platforms"`
	// Files maps a platform to the vendor release file to upload in an
	// air-gapped network ("{v}" = version without the leading "v").
	Files map[string]string `json:"files,omitempty"`
	// Releases is where an operator downloads those files by hand.
	Releases string `json:"releases,omitempty"`
}

// listTools (admin): the catalog and what the hub currently holds.
func (s *Server) listTools(w http.ResponseWriter, r *http.Request) {
	cat := make([]catalogEntry, 0, len(tools.Catalog))
	for _, t := range tools.Catalog {
		e := catalogEntry{Tool: t, Platforms: t.PlatformList(), Files: map[string]string{}}
		for _, p := range e.Platforms {
			if a, ok := t.AssetFor(p); ok && a.Name != "" {
				e.Files[p] = a.Name
			}
		}
		switch {
		case t.Repo != "":
			e.Releases = "https://github.com/" + t.Repo + "/releases"
		case t.Name == tools.GrypeDB:
			e.Releases = "https://grype.anchore.io/databases/v6/latest.json"
			e.Files[tools.AnyPlatform] = "vulnerability-db_v6.*.tar.zst (the file named in latest.json)"
		}
		cat = append(cat, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{"catalog": cat, "installed": s.tools.snapshot()})
}

func managed(name string) (tools.Tool, error) {
	t, ok := tools.Lookup(name)
	if !ok {
		return t, fmt.Errorf("unknown tool %q", name)
	}
	if t.Kind == tools.KindSystem {
		return t, fmt.Errorf("%s is installed by each agent from its OS package repository", t.Title)
	}
	return t, nil
}

// installTool (admin): download a release from the vendor in the background.
// Body (optional): {"version": "v1.2.3", "platforms": ["linux/amd64"]}.
func (s *Server) installTool(w http.ResponseWriter, r *http.Request) {
	t, err := managed(r.PathValue("name"))
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	var req struct {
		Version   string   `json:"version"`
		Platforms []string `json:"platforms"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			httpError(w, http.StatusBadRequest, err)
			return
		}
	}
	req.Version = strings.TrimSpace(req.Version)
	if req.Version != "" {
		if err := tools.ValidVersion(req.Version); err != nil {
			httpError(w, http.StatusBadRequest, err)
			return
		}
	}
	for _, p := range req.Platforms {
		if _, ok := t.AssetFor(p); !ok {
			httpError(w, http.StatusBadRequest, fmt.Errorf("%s is not available for %q", t.Title, p))
			return
		}
	}
	if err := s.tools.begin(t.Name); err != nil {
		httpError(w, http.StatusConflict, err)
		return
	}
	go s.runInstall(t, req.Version, req.Platforms)
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "installing", "tool": t.Name})
}

func (s *Server) runInstall(t tools.Tool, version string, platforms []string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	slog.Info("installing tool", "tool", t.Name, "version", version, "platforms", platforms)

	staging, err := os.MkdirTemp(s.tools.dir, ".staging-")
	if err != nil {
		s.tools.fail(t.Name, err)
		return
	}
	defer os.RemoveAll(staging)

	res, err := s.fetcher.Fetch(ctx, t, version, platforms, func(p string) string {
		return filepath.Join(staging, platformDir(p))
	})
	if err == nil {
		err = s.promote(t.Name, res)
	}
	if err != nil {
		slog.Error("tool installation failed", "tool", t.Name, "error", err)
		s.tools.fail(t.Name, err)
		return
	}
	v := version
	if len(res) > 0 {
		v = res[0].Version
	}
	s.tools.commit(t.Name, "download", v, res)
	slog.Info("tool installed", "tool", t.Name, "version", v, "files", len(res))
}

// promote moves verified files from staging to their served location.
func (s *Server) promote(name string, res []tools.Result) error {
	for i, r := range res {
		dir := s.tools.fileDir(name, r.Platform)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		dst := filepath.Join(dir, r.File)
		if err := os.Rename(r.Path, dst); err != nil {
			return err
		}
		res[i].Path = dst
	}
	return nil
}

var grypeDBName = regexp.MustCompile(`vulnerability-db_(v[0-9][0-9.]*)_([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z)`)

// uploadTool (admin): store a vendor file an operator brought into an
// air-gapped network. Query: platform, version, sha256 (optional, the
// vendor-published checksum of the uploaded file), filename (optional).
// The body is the release asset exactly as the vendor publishes it.
func (s *Server) uploadTool(w http.ResponseWriter, r *http.Request) {
	t, err := managed(r.PathValue("name"))
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	q := r.URL.Query()
	platform := q.Get("platform")
	if t.Kind == tools.KindData {
		platform = tools.AnyPlatform
	}
	a, ok := t.AssetFor(platform)
	if !ok {
		httpError(w, http.StatusBadRequest, fmt.Errorf("%s is not available for %q", t.Title, platform))
		return
	}
	version := strings.TrimSpace(q.Get("version"))
	built := ""
	if t.Name == tools.GrypeDB {
		if m := grypeDBName.FindStringSubmatch(q.Get("filename")); m != nil {
			version, built = m[1], m[2]
		}
	}
	if version == "" {
		version = "manual"
	}
	if err := tools.ValidVersion(version); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(q.Get("sha256")), "sha256:"))

	if err := s.tools.begin(t.Name); err != nil {
		httpError(w, http.StatusConflict, err)
		return
	}
	res, err := s.storeUpload(t, a, platform, version, want, http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload))
	if err != nil {
		s.tools.fail(t.Name, err)
		httpError(w, http.StatusBadRequest, err)
		return
	}
	res.Built = built
	s.tools.commit(t.Name, "upload", version, []tools.Result{res})
	slog.Info("tool uploaded", "tool", t.Name, "platform", platform, "version", version, "verified", res.Verified)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) storeUpload(t tools.Tool, a tools.Asset, platform, version, want string, body io.Reader) (tools.Result, error) {
	staging, err := os.MkdirTemp(s.tools.dir, ".upload-")
	if err != nil {
		return tools.Result{}, err
	}
	defer os.RemoveAll(staging)

	src := filepath.Join(staging, "asset")
	f, err := os.Create(src)
	if err != nil {
		return tools.Result{}, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return tools.Result{}, err
	}
	if n == 0 {
		return tools.Result{}, errors.New("empty upload")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if want != "" && want != got {
		return tools.Result{}, fmt.Errorf("checksum mismatch: expected %s, uploaded file is %s", want, got)
	}

	out := filepath.Join(staging, a.File)
	sum, size, err := tools.Extract(a, src, out)
	if err != nil {
		return tools.Result{}, fmt.Errorf("%s: %w (upload the release file exactly as the vendor publishes it)", t.Title, err)
	}
	res := []tools.Result{{Platform: platform, File: a.File, SHA256: sum, Size: size, Verified: want != "", Version: version, Path: out}}
	if err := s.promote(t.Name, res); err != nil {
		return tools.Result{}, err
	}
	return res[0], nil
}

func (s *Server) deleteTool(w http.ResponseWriter, r *http.Request) {
	t, err := managed(r.PathValue("name"))
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.tools.remove(t.Name); err != nil {
		httpError(w, http.StatusConflict, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"removed": t.Name})
}

// ManifestEntry tells an agent what to download.
type ManifestEntry struct {
	Name    string     `json:"name"`
	Kind    tools.Kind `json:"kind"`
	Version string     `json:"version"`
	Built   string     `json:"built,omitempty"`
	File    string     `json:"file"`
	SHA256  string     `json:"sha256"`
	Size    int64      `json:"size"`
	URL     string     `json:"url"`
}

// toolManifest (agent): files available for ?platform=os/arch.
func (s *Server) toolManifest(w http.ResponseWriter, r *http.Request) {
	platform := r.URL.Query().Get("platform")
	if !tools.ValidPlatform(platform) || platform == tools.AnyPlatform {
		httpError(w, http.StatusBadRequest, fmt.Errorf("unknown platform %q", platform))
		return
	}
	entries := []ManifestEntry{}
	for name, st := range s.tools.snapshot() {
		t, ok := tools.Lookup(name)
		if !ok {
			continue
		}
		for _, f := range st.Files {
			if f.Platform != platform && f.Platform != tools.AnyPlatform {
				continue
			}
			entries = append(entries, ManifestEntry{
				Name: name, Kind: t.Kind, Version: f.Version, Built: f.Built, File: f.File, SHA256: f.SHA256, Size: f.Size,
				URL: "/api/v1/tools/files/" + name + "/" + platformDir(f.Platform) + "/" + f.File,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"platform": platform, "tools": entries})
}

// toolFile (agent): serve one stored file. Only files recorded in the state
// are reachable, so the path parameters can never escape the tools dir.
func (s *Server) toolFile(w http.ResponseWriter, r *http.Request) {
	name, plat, file := r.PathValue("name"), strings.Replace(r.PathValue("platform"), "_", "/", 1), r.PathValue("file")
	rec, ok := s.tools.file(name, plat, file)
	if !ok {
		httpError(w, http.StatusNotFound, errors.New("no such tool file"))
		return
	}
	f, err := os.Open(filepath.Join(s.tools.fileDir(name, rec.Platform), rec.File))
	if err != nil {
		httpError(w, http.StatusNotFound, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Itopsy-SHA256", rec.SHA256)
	http.ServeContent(w, r, rec.File, time.Time{}, f)
}
