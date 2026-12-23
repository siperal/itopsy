// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gcpgraph "siperal.com/itopsy/collector/internal/gcp"
	"siperal.com/itopsy/collector/pkg/gcpcollect"
)

// fakeGCP: a token endpoint and one empty project.
func fakeGCP(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			fmt.Fprint(w, `{"access_token":"tok","expires_in":3599}`)
		case r.URL.Path == "/v3/projects/prod-app-1":
			fmt.Fprint(w, `{"name":"projects/111","projectId":"prod-app-1","state":"ACTIVE"}`)
		default:
			fmt.Fprint(w, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func gcpKey(t *testing.T) string {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	raw, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "itopsy@audit-proj-1.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	return string(raw)
}

func TestGCPConnector(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin", SecretsKey: "k"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.ticketWG.Wait)
	api := fakeGCP(t)
	var got gcpcollect.Options
	srv.gcpClient = func(o gcpcollect.Options) (*gcpcollect.Client, error) {
		got = o
		o.Endpoints = gcpcollect.Endpoints{ResourceManager: api.URL, Compute: api.URL, Storage: api.URL, IAM: api.URL, Token: api.URL + "/token", Metadata: api.URL}
		return gcpcollect.NewClient(o)
	}
	h := srv.Handler()
	do := func(method, path string, body any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	if code, _ := do("PUT", "/api/v1/integrations/gcp", map[string]any{"projects": "Not A Project"}); code != http.StatusBadRequest {
		t.Errorf("bad project accepted: %d", code)
	}
	cfg := map[string]any{"enabled": true, "projects": "prod-app-1"}
	if code, out := do("PUT", "/api/v1/integrations/gcp", cfg); code != http.StatusOK {
		t.Fatalf("put: %d %v", code, out)
	}
	if _, out := do("POST", "/api/v1/integrations/gcp/test", nil); out["ok"] != false {
		t.Errorf("test without a key = %v", out)
	}
	cfg["secrets"] = map[string]string{"serviceAccountKey": `{"type":"authorized_user"}`}
	do("PUT", "/api/v1/integrations/gcp", cfg)
	if _, out := do("POST", "/api/v1/integrations/gcp/test", nil); out["ok"] != false || !strings.Contains(fmt.Sprint(out["error"]), "not a service account key") {
		t.Errorf("test with a user credential = %v", out)
	}
	key := gcpKey(t)
	cfg["secrets"] = map[string]string{"serviceAccountKey": key}
	if code, out := do("PUT", "/api/v1/integrations/gcp", cfg); code != http.StatusOK {
		t.Fatalf("put key (%d bytes): %d %v", len(key), code, out)
	}
	if _, out := do("GET", "/api/v1/integrations", nil); strings.Contains(fmt.Sprint(out), "PRIVATE KEY") {
		t.Error("the key is shown")
	}
	if _, out := do("POST", "/api/v1/integrations/gcp/test", nil); out["ok"] != true {
		t.Errorf("test = %v", out)
	}
	if code, out := do("POST", "/api/v1/connectors/gcp/run", nil); code != http.StatusAccepted {
		t.Fatalf("run: %d %v", code, out)
	}
	srv.ticketWG.Wait()
	if string(got.ServiceAccountKey) != key || len(got.Projects) != 1 {
		t.Errorf("options = %+v", got.Projects)
	}
	if st := srv.connectors.get("gcp"); st.LastError != "" || st.LastJob == "" {
		t.Fatalf("state = %+v", st)
	}
	j := <-srv.queue
	f, err := os.Open(filepath.Join(j.dir, gcpgraph.Folder, "itopsy_audit-proj-1.iam.gserviceaccount.com.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if s, err := gcpgraph.Parse(f); err != nil || s.Projects[0].ID != "prod-app-1" {
		t.Errorf("snapshot: %v %+v", err, s)
	}
	// The hub's own service account.
	if code, out := do("PUT", "/api/v1/integrations/gcp", map[string]any{"enabled": true, "useMetadataServer": true}); code != http.StatusOK {
		t.Errorf("metadata: %d %v", code, out)
	}
	if _, out := do("POST", "/api/v1/integrations/gcp/test", nil); out["ok"] != true {
		t.Errorf("metadata test = %v", out)
	}
}

func TestGCPImport(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) int {
		r := httptest.NewRequest("POST", "/api/v1/import?type=gcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	raw, err := os.ReadFile("../gcp/testdata/prod.json")
	if err != nil {
		t.Fatal(err)
	}
	if code := post(string(raw)); code != http.StatusAccepted {
		t.Errorf("snapshot refused: %d", code)
	}
	if code := post(`{"format": "other"}`); code != http.StatusBadRequest {
		t.Errorf("foreign file accepted: %d", code)
	}
	if _, ok := allowedName("gcp/itopsy_x.json"); !ok {
		t.Error("gcp/*.json not allowed in bundles")
	}
	if gcpcollect.FileName("../../etc/passwd") != ".._.._etc_passwd.json" {
		t.Errorf("file name = %s", gcpcollect.FileName("../../etc/passwd"))
	}
}
