// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretBoxRoundTrip(t *testing.T) {
	dir := t.TempDir()
	b, err := newSecretBox("key-one", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Set("jira", "token", "s3cret"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "secrets.json"))
	if bytes.Contains(raw, []byte("s3cret")) {
		t.Fatal("secret stored in plain text")
	}

	// Reopened with the same key: readable.
	b2, _ := newSecretBox("key-one", dir)
	if v, err := b2.Get("jira", "token"); err != nil || v != "s3cret" {
		t.Fatalf("Get = %q, %v", v, err)
	}
	if !b2.IsSet("jira")["token"] {
		t.Fatal("IsSet does not report the field")
	}
	// Wrong key: refused.
	b3, _ := newSecretBox("key-two", dir)
	if _, err := b3.Get("jira", "token"); err == nil {
		t.Fatal("decrypted with the wrong key")
	}
	// A ciphertext moved to another field does not decrypt.
	b2.values["snow"] = map[string]string{"password": b2.values["jira"]["token"]}
	if _, err := b2.Get("snow", "password"); err == nil {
		t.Fatal("ciphertext accepted under another field")
	}
	// Empty value deletes.
	_ = b2.Set("jira", "token", "")
	if _, err := b2.Get("jira", "token"); err != errNoSecret {
		t.Fatalf("after delete: %v", err)
	}
}

func f(id string, sev string, affected ...string) Finding {
	return Finding{ID: id, Severity: sev, Affected: affected}
}

func TestDiffFindings(t *testing.T) {
	before := []Finding{f("a", "High", "h1"), f("b", "Low", "h1", "h2"), f("c", "Medium", "x")}
	after := []Finding{f("a", "High", "h1"), f("b", "Low", "h2"), f("d", "Critical", "y")}
	for _, l := range [][]Finding{before, after} {
		for i := range l {
			l[i].Fingerprint = fingerprint(l[i])
		}
	}
	d := DiffFindings(before, after)
	if len(d.New) != 1 || d.New[0].ID != "d" {
		t.Errorf("new = %+v", d.New)
	}
	if len(d.Resolved) != 1 || d.Resolved[0].ID != "c" {
		t.Errorf("resolved = %+v", d.Resolved)
	}
	if len(d.Changed) != 1 || d.Changed[0].After.ID != "b" {
		t.Errorf("changed = %+v", d.Changed)
	}
	if d.Unchanged != 1 {
		t.Errorf("unchanged = %d", d.Unchanged)
	}
}

func TestFingerprintIgnoresAffectedOrder(t *testing.T) {
	if fingerprint(f("a", "", "x", "y")) != fingerprint(f("a", "", "y", "x")) {
		t.Fatal("fingerprint depends on the order of affected")
	}
}

func TestSnapshotStoreSkipsIdentical(t *testing.T) {
	s, err := openSnapshotStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, stored, _ := s.Add([]Finding{f("a", "High", "h")}, nil, now); !stored {
		t.Fatal("first snapshot not stored")
	}
	if _, stored, _ := s.Add([]Finding{f("a", "High", "h")}, nil, now.Add(time.Second)); stored {
		t.Fatal("identical snapshot stored")
	}
	if _, stored, _ := s.Add([]Finding{f("a", "High", "h", "k")}, nil, now.Add(2*time.Second)); !stored {
		t.Fatal("changed snapshot not stored")
	}
	if got := len(s.List()); got != 2 {
		t.Fatalf("snapshots = %d", got)
	}
	prev, err := s.Get("previous")
	if err != nil || len(prev.Findings[0].Affected) != 1 {
		t.Fatalf("previous = %+v, %v", prev, err)
	}
	if _, err := s.Get("../../etc/passwd"); err == nil {
		t.Fatal("unknown id accepted")
	}
}

func TestTokenLifecycle(t *testing.T) {
	s, err := openTokenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, _, err := s.Create("x", "root", "", nil, now); err == nil {
		t.Fatal("unknown role accepted")
	}
	exp := now.Add(time.Hour)
	tok, plain, err := s.Create("claude", "viewer", "alice", &exp, now)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Hash != "" || !strings.HasPrefix(plain, apiTokenPrefix) {
		t.Fatalf("token = %+v plain=%q", tok, plain)
	}
	if got, ok := s.Verify(plain, now); !ok || got.Role != "viewer" {
		t.Fatalf("Verify = %+v %v", got, ok)
	}
	if _, ok := s.Verify(plain+"x", now); ok {
		t.Fatal("wrong token accepted")
	}
	if _, ok := s.Verify(plain, exp); ok {
		t.Fatal("expired token accepted")
	}
	if !s.Revoke(tok.ID) {
		t.Fatal("revoke failed")
	}
	if _, ok := s.Verify(plain, now); ok {
		t.Fatal("revoked token accepted")
	}
}

func TestSnapshotAndTokenRoutes(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AgentToken: "agent", AdminToken: "admin", SecretsKey: "k"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.ticketWG.Wait) // background ticketing after a snapshot writes into the data dir
	h := srv.Handler()
	do := func(method, path, token string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	snap := map[string]any{"findings": []Finding{f("vuln:lodash@4.17.20", "High", "dev1")}}
	if rec := do("POST", "/api/v1/findings/snapshot", "agent", snap); rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent token posted a snapshot: %d", rec.Code)
	}
	if rec := do("POST", "/api/v1/findings/snapshot", "admin", snap); rec.Code != http.StatusOK {
		t.Fatalf("snapshot: %d %s", rec.Code, rec.Body)
	}
	_ = do("POST", "/api/v1/findings/snapshot", "admin", map[string]any{"findings": []Finding{}})
	rec := do("GET", "/api/v1/findings/diff", "admin", nil)
	var d FindingsDiff
	_ = json.Unmarshal(rec.Body.Bytes(), &d)
	if len(d.Resolved) != 1 || len(d.New) != 0 {
		t.Fatalf("diff = %s", rec.Body)
	}

	rec = do("POST", "/api/v1/tokens", "admin", map[string]string{"name": "mcp", "role": "admin"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create token: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if rec := do("POST", "/api/v1/tokens/verify", "admin", map[string]string{"token": created.Secret}); rec.Code != http.StatusOK {
		t.Fatalf("verify: %d", rec.Code)
	}
	if rec := do("GET", "/api/v1/tokens", "admin", nil); strings.Contains(rec.Body.String(), `"hash"`) {
		t.Fatal("token list exposes hashes")
	}
}
