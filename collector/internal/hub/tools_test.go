// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testHub(t *testing.T) *httptest.Server {
	t.Helper()
	s, err := New(Config{DataDir: t.TempDir(), AgentToken: "agent", AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv
}

func call(t *testing.T, method, url, token string, body []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestToolUploadManifestDownload(t *testing.T) {
	srv := testHub(t)
	script := []byte("#!/bin/sh\necho linpeas\n")
	sum := sha256.Sum256(script)
	want := hex.EncodeToString(sum[:])

	// A wrong vendor checksum is refused.
	code, _ := call(t, "POST", srv.URL+"/api/v1/tools/peass/upload?platform=linux/amd64&version=20260101-abc&sha256="+strings.Repeat("0", 64), "admin", script)
	if code != http.StatusBadRequest {
		t.Fatalf("mismatching checksum accepted: %d", code)
	}
	// The agent token cannot manage tools.
	if code, _ := call(t, "POST", srv.URL+"/api/v1/tools/peass/upload?platform=linux/amd64", "agent", script); code != http.StatusUnauthorized {
		t.Fatalf("agent token managed tools: %d", code)
	}

	code, body := call(t, "POST", srv.URL+"/api/v1/tools/peass/upload?platform=linux/amd64&version=20260101-abc&sha256="+want, "admin", script)
	if code != http.StatusOK {
		t.Fatalf("upload: %d %s", code, body)
	}

	code, body = call(t, "GET", srv.URL+"/api/v1/tools/manifest?platform=linux/amd64", "agent", nil)
	if code != http.StatusOK {
		t.Fatalf("manifest: %d %s", code, body)
	}
	var m struct {
		Tools []ManifestEntry `json:"tools"`
	}
	if err := json.Unmarshal(body, &m); err != nil || len(m.Tools) != 1 {
		t.Fatalf("manifest: %v %s", err, body)
	}
	e := m.Tools[0]
	if e.Name != "peass" || e.SHA256 != want || e.Version != "20260101-abc" || e.File != "linpeas.sh" {
		t.Fatalf("unexpected entry %+v", e)
	}

	code, got := call(t, "GET", srv.URL+e.URL, "agent", nil)
	if code != http.StatusOK || !bytes.Equal(got, script) {
		t.Fatalf("download: %d %q", code, got)
	}

	// Other platforms see nothing; unknown files and traversal are 404.
	_, body = call(t, "GET", srv.URL+"/api/v1/tools/manifest?platform=windows/amd64", "agent", nil)
	if strings.Contains(string(body), "linpeas") {
		t.Fatal("linux file offered to windows")
	}
	for _, p := range []string{
		"/api/v1/tools/files/peass/linux_amd64/state.json",
		"/api/v1/tools/files/peass/linux_amd64/..%2f..%2fstate.json",
		"/api/v1/tools/files/peass/..%2f..%2f/linpeas.sh",
	} {
		if code, _ := call(t, "GET", srv.URL+p, "agent", nil); code == http.StatusOK {
			t.Fatalf("%s served", p)
		}
	}

	// nmap is a system package and cannot be uploaded.
	if code, _ := call(t, "POST", srv.URL+"/api/v1/tools/nmap/upload?platform=linux/amd64", "admin", script); code != http.StatusBadRequest {
		t.Fatalf("nmap upload accepted: %d", code)
	}

	if code, _ := call(t, "DELETE", srv.URL+"/api/v1/tools/peass", "admin", nil); code != http.StatusOK {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := call(t, "GET", srv.URL+e.URL, "agent", nil); code != http.StatusNotFound {
		t.Fatalf("deleted file still served: %d", code)
	}
}

func TestGrypeDBUploadParsesName(t *testing.T) {
	srv := testHub(t)
	code, body := call(t, "POST", srv.URL+"/api/v1/tools/grype-db/upload?filename=vulnerability-db_v6.1.11_2026-12-16T00:24:39Z_1797488389.tar.zst", "admin", []byte("zst"))
	if code != http.StatusOK {
		t.Fatalf("upload: %d %s", code, body)
	}
	_, body = call(t, "GET", srv.URL+"/api/v1/tools/manifest?platform=darwin/arm64", "agent", nil)
	if !strings.Contains(string(body), `"version":"v6.1.11"`) || !strings.Contains(string(body), `"built":"2026-12-16T00:24:39Z"`) {
		t.Fatalf("grype db metadata missing: %s", body)
	}
}

func TestAgentToolsHeader(t *testing.T) {
	got := agentTools("syft=v1.0.0 grype=v0.9.0 junk")
	if got["syft"] != "v1.0.0" || got["grype"] != "v0.9.0" || len(got) != 2 {
		t.Fatalf("unexpected %v", got)
	}
}
