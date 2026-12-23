// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

func TestAllowedName(t *testing.T) {
	cases := map[string]bool{
		"host.json":           true,
		"./nmap.xml":          true,
		"ad/users.json":       true,
		"ad/../../etc/passwd": false,
		"/etc/passwd":         false,
		"../host.json":        false,
		"ad/sub/x.json":       false,
		"random.sh":           false,
		"ad\\users.json":      true,
	}
	for in, want := range cases {
		if _, ok := allowedName(in); ok != want {
			t.Errorf("allowedName(%q) = %v, want %v", in, ok, want)
		}
	}
}

func TestExtractTarGzSkipsUnsafe(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"host.json":      `{"id":"a"}`,
		"../evil.json":   "x",
		"ad/users.json":  "{}",
		"something.else": "x",
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.WriteHeader(&tar.Header{Name: "link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	tw.Close()
	gz.Close()

	dir := t.TempDir()
	n, err := extractTarGz(&buf, dir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("extracted %d files, want 2", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "ad", "users.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil.json")); err == nil {
		t.Fatal("path traversal not blocked")
	}
}

func TestBudgetLimitsExtraction(t *testing.T) {
	dir := t.TempDir()
	b := &budget{files: 3, bytes: 10}
	if err := b.write(filepath.Join(dir, "a"), strings.NewReader("12345")); err != nil {
		t.Fatal(err)
	}
	if err := b.write(filepath.Join(dir, "b"), strings.NewReader("123456")); err == nil {
		t.Error("total size limit not enforced")
	}
	b = &budget{files: 1, bytes: 10}
	_ = b.write(filepath.Join(dir, "c"), strings.NewReader("1"))
	if err := b.write(filepath.Join(dir, "d"), strings.NewReader("1")); err == nil {
		t.Error("file count limit not enforced")
	}
}

func TestLeftoversAreRemovedOnStart(t *testing.T) {
	dir := t.TempDir()
	stale := []string{filepath.Join(dir, "incoming-1"), filepath.Join(dir, "tools", ".staging-1"), filepath.Join(dir, "tools", ".upload-1")}
	for _, d := range stale {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := New(Config{DataDir: dir}, nil); err != nil {
		t.Fatal(err)
	}
	for _, d := range stale {
		if _, err := os.Stat(d); err == nil {
			t.Errorf("%s was not removed", d)
		}
	}
}

// Run with -race: the response must not read a job the worker already changes.
func TestEnqueueDoesNotShareJobWithWorker(t *testing.T) {
	s, err := New(Config{DataDir: t.TempDir(), AgentToken: "agent", AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { s.Worker(ctx); close(stopped) }()
	defer func() { cancel(); <-stopped }()
	for range 50 {
		r := httptest.NewRequest("POST", "/api/v1/import?type=ad", strings.NewReader("{}"))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusAccepted {
			t.Fatalf("import: %d %s", w.Code, w.Body)
		}
	}
}

func TestOldUploadsAreRemoved(t *testing.T) {
	// The driver connects lazily: nothing is sent to this address.
	d, err := neo4j.NewDriverWithContext("bolt://127.0.0.1:1", neo4j.NoAuth())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DataDir: t.TempDir()}, d)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	add := func(status string, age time.Duration) string {
		j, err := s.newJob("import", "dev", "", "")
		if err != nil {
			t.Fatal(err)
		}
		j.Status = status
		s.store.addJob(j)
		if err := os.Chtimes(j.dir, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return j.dir
	}
	old, recent, queued := add("failed", 2*failedUploadTTL), add("failed", time.Hour), add("queued", 2*failedUploadTTL)
	s.removeOldUploads(now)
	if _, err := os.Stat(old); err == nil {
		t.Error("old failed upload was kept")
	}
	for _, dir := range []string{recent, queued} {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("upload removed too early: %v", err)
		}
	}
}

func TestVEXImport(t *testing.T) {
	s, err := New(Config{DataDir: t.TempDir(), AgentToken: "agent", AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/v1/import?type=vex", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	if w := post(`{"matches": []}`); w.Code != http.StatusBadRequest {
		t.Errorf("a grype report accepted as VEX: %d", w.Code)
	}
	if w := post(`{"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}`); w.Code != http.StatusAccepted {
		t.Errorf("OpenVEX refused: %d %s", w.Code, w.Body)
	}
	if name, ok := allowedName("vex.json"); !ok || name != "vex.json" {
		t.Error("vex.json not allowed in bundles")
	}
}

func TestOpenGraphImport(t *testing.T) {
	s, err := New(Config{DataDir: t.TempDir(), AgentToken: "agent", AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/v1/import?type=opengraph", bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	good := `{"graph": {"nodes": [{"id": "a", "kinds": ["X_Node"]}], "edges": []}}`
	if w := post([]byte(good)); w.Code != http.StatusAccepted {
		t.Errorf("json refused: %d %s", w.Code, w.Body)
	}
	if w := post([]byte(`{"nodes": []}`)); w.Code != http.StatusBadRequest {
		t.Errorf("payload without graph accepted: %d", w.Code)
	}
	zipOf := func(files map[string]string) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, body := range files {
			f, _ := zw.Create(name)
			_, _ = f.Write([]byte(body))
		}
		_ = zw.Close()
		return buf.Bytes()
	}
	if w := post(zipOf(map[string]string{"a/users.json": good, "b/users.json": good, "readme.txt": "x"})); w.Code != http.StatusAccepted {
		t.Errorf("zip refused: %d %s", w.Code, w.Body)
	}
	if w := post(zipOf(map[string]string{"x.json": `{"oops": 1}`})); w.Code != http.StatusBadRequest {
		t.Errorf("zip with a bad payload accepted: %d", w.Code)
	}
	if w := post(zipOf(map[string]string{"readme.txt": "x"})); w.Code != http.StatusBadRequest {
		t.Errorf("zip without json accepted: %d", w.Code)
	}
	if _, ok := allowedName("opengraph/okta.json"); !ok {
		t.Error("opengraph/*.json not allowed in bundles")
	}
	if _, ok := allowedName("opengraph/../../etc/x.json"); ok {
		t.Error("path traversal allowed")
	}
}

func TestAzureHoundImport(t *testing.T) {
	s, err := New(Config{DataDir: t.TempDir(), AgentToken: "agent", AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/v1/import?type=azurehound", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	good := `{"data": [{"kind": "AZUser", "data": {"id": "u1", "tenantId": "t"}}], "meta": {"type": "azure", "version": 5}}`
	if w := post(good); w.Code != http.StatusAccepted {
		t.Errorf("export refused: %d %s", w.Code, w.Body)
	}
	if w := post(`{"data": [{"kind": "User", "data": {}}]}`); w.Code != http.StatusBadRequest {
		t.Errorf("non-AzureHound payload accepted: %d", w.Code)
	}
	if _, ok := allowedName("azure/azurehound.json"); !ok {
		t.Error("azure/*.json not allowed in bundles")
	}
}
