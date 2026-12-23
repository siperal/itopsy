// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"siperal.com/itopsy/collector/internal/azurerm"
	"siperal.com/itopsy/collector/pkg/azurecollect"
)

const (
	azTenant = "6c12b0b0-b2cc-4a73-8252-3b5a5ec4e3d1"
	azApp    = "0f0e0d0c-0000-4000-8000-000000000001"
	azSub    = "0b1f6471-1bf0-4dda-aec3-111122223333"
)

// fakeARM: a token endpoint and one empty subscription.
func fakeARM(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()
			if r.PostForm.Get("client_secret") != "az-s3cret" {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret provided."}`)
				return
			}
			fmt.Fprint(w, `{"access_token":"tok","expires_in":3599}`)
		case r.URL.Path == "/subscriptions":
			fmt.Fprintf(w, `{"value":[{"subscriptionId":%q,"displayName":"Production","state":"Enabled","tenantId":%q}]}`, azSub, azTenant)
		default:
			fmt.Fprint(w, `{"value":[]}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAzureConnector(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin", SecretsKey: "k"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.ticketWG.Wait)
	arm := fakeARM(t)
	var got azurecollect.Options
	srv.azureClient = func(o azurecollect.Options) (*azurecollect.Client, error) {
		got = o
		o.ARMEndpoint, o.LoginEndpoint, o.IMDSEndpoint = arm.URL, arm.URL, arm.URL
		return azurecollect.NewClient(o)
	}
	h := srv.Handler()
	do := func(method, path, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	for _, bad := range []string{`{"tenant": "contoso.onmicrosoft.com"}`, `{"appId": "x"}`, `{"subscriptions": "nope"}`, `{"enabled": true}`} {
		if code, _ := do("PUT", "/api/v1/integrations/azure", bad); code != http.StatusBadRequest {
			t.Errorf("%s accepted: %d", bad, code)
		}
	}
	cfg := fmt.Sprintf(`{"enabled": true, "tenant": %q, "appId": %q, "subscriptions": %q`, azTenant, azApp, azSub)
	if code, out := do("PUT", "/api/v1/integrations/azure", cfg+`}`); code != http.StatusOK {
		t.Fatalf("put: %d %v", code, out)
	}
	if _, out := do("POST", "/api/v1/integrations/azure/test", ""); out["ok"] != false {
		t.Errorf("test without the secret = %v", out)
	}
	if code, _ := do("PUT", "/api/v1/integrations/azure", cfg+`, "secrets": {"clientSecret": "az-s3cret"}}`); code != http.StatusOK {
		t.Fatal(code)
	}
	if code, out := do("GET", "/api/v1/integrations", ""); code != http.StatusOK || strings.Contains(fmt.Sprint(out), "az-s3cret") || !strings.Contains(fmt.Sprint(out), "clientSecret") {
		t.Errorf("view leaks the secret: %v", out)
	}
	if _, out := do("POST", "/api/v1/integrations/azure/test", ""); out["ok"] != true {
		t.Errorf("test = %v", out)
	}
	if code, out := do("POST", "/api/v1/connectors/azure/run", ""); code != http.StatusAccepted {
		t.Fatalf("run: %d %v", code, out)
	}
	srv.ticketWG.Wait()
	if got.TenantID != azTenant || got.ClientID != azApp || got.ClientSecret != "az-s3cret" || len(got.Subscriptions) != 1 {
		t.Errorf("options = %+v", got)
	}
	if st := srv.connectors.get("azure"); st.LastError != "" || st.LastJob == "" {
		t.Fatalf("state = %+v", st)
	}
	j := <-srv.queue
	f, err := os.Open(filepath.Join(j.dir, azurerm.Folder, azTenant+".json"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if s, err := azurerm.Parse(f); err != nil || len(s.Subscriptions) != 1 {
		t.Errorf("snapshot: %v %+v", err, s)
	}

	// A wrong secret fails the run with Azure's reason.
	do("PUT", "/api/v1/integrations/azure", cfg+`, "secrets": {"clientSecret": "wrong"}}`)
	do("POST", "/api/v1/connectors/azure/run", "")
	srv.ticketWG.Wait()
	if st := srv.connectors.get("azure"); !strings.Contains(st.LastError, "AADSTS7000215") {
		t.Errorf("state after failure = %+v", st)
	}
	// The managed identity needs no tenant or secret.
	if code, out := do("PUT", "/api/v1/integrations/azure", `{"enabled": true, "useManagedIdentity": true}`); code != http.StatusOK {
		t.Errorf("managed identity: %d %v", code, out)
	}
	if _, out := do("POST", "/api/v1/integrations/azure/test", ""); out["ok"] != true {
		t.Errorf("managed identity test = %v", out)
	}
}

func TestAzureImport(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body string) int {
		r := httptest.NewRequest("POST", "/api/v1/import?type=azure", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer admin")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	raw, err := os.ReadFile("../azurerm/testdata/prod.json")
	if err != nil {
		t.Fatal(err)
	}
	if code := post(string(raw)); code != http.StatusAccepted {
		t.Errorf("snapshot refused: %d", code)
	}
	if code := post(`{"format": "other"}`); code != http.StatusBadRequest {
		t.Errorf("foreign file accepted: %d", code)
	}
	if _, ok := allowedName("azurerm/" + azTenant + ".json"); !ok {
		t.Error("azurerm/*.json not allowed in bundles")
	}
}
