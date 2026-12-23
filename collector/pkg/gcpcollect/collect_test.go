// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package gcpcollect

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

const saEmail = "itopsy@audit-proj-1.iam.gserviceaccount.com"

// testKey is a service account key file with a fresh RSA key.
func testKey(t *testing.T) ([]byte, *rsa.PublicKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	raw, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": saEmail, "private_key_id": "kid1",
		"private_key": string(pemKey), "token_uri": "https://evil.example.com/token"})
	return raw, &k.PublicKey
}

func fakeGoogle(t *testing.T, pub *rsa.PublicKey) (*httptest.Server, *int32) {
	var tokens int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f, _ := url.ParseQuery(string(body))
		parts := strings.Split(f.Get("assertion"), ".")
		if f.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || len(parts) != 3 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var c map[string]any
		_ = json.Unmarshal(claims, &c)
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil || c["iss"] != saEmail || c["scope"] != Scope || !strings.HasSuffix(c["aud"].(string), "/token") {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`)
			return
		}
		atomic.AddInt32(&tokens, 1)
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3599,"token_type":"Bearer"}`)
	})
	mux.HandleFunc("GET /computeMetadata/v1/instance/service-accounts/default/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/email") {
			fmt.Fprint(w, "vm-sa@audit-proj-1.iam.gserviceaccount.com")
			return
		}
		fmt.Fprint(w, `{"access_token":"tok","expires_in":3599}`)
	})
	api := func(pattern, body string) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, body)
		})
	}
	mux.HandleFunc("GET /v3/projects:search", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("pageToken") == "" {
			fmt.Fprint(w, `{"projects":[{"name":"projects/111","projectId":"prod-app-1","displayName":"Prod","parent":"folders/22","state":"ACTIVE"}],"nextPageToken":"p2"}`)
			return
		}
		fmt.Fprint(w, `{"projects":[{"name":"projects/333","projectId":"data-lake-2","parent":"organizations/9","state":"ACTIVE"},
		                            {"name":"projects/444","projectId":"old-thing-3","parent":"organizations/9","state":"DELETE_REQUESTED"}]}`)
	})
	api("GET /v3/folders/22", `{"name":"folders/22","displayName":"Production","parent":"organizations/9"}`)
	api("GET /v3/organizations/9", `{"name":"organizations/9","displayName":"example.com"}`)
	api("GET /v3/projects/prod-app-1", `{"name":"projects/111","projectId":"prod-app-1","parent":"folders/22","state":"ACTIVE"}`)
	mux.HandleFunc("POST /v3/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "organizations/9:getIamPolicy"):
			fmt.Fprint(w, `{"bindings":[{"role":"roles/owner","members":["user:admin@example.com"]}]}`)
		case strings.HasSuffix(r.URL.Path, "folders/22:getIamPolicy"):
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"error":{"code":403,"message":"The caller does not have permission","status":"PERMISSION_DENIED"}}`)
		default:
			fmt.Fprint(w, `{"bindings":[{"role":"roles/editor","members":["serviceAccount:111-compute@developer.gserviceaccount.com","user:contractor@gmail.com"]},
			  {"role":"roles/viewer","members":["allUsers"],"condition":{"expression":"request.time < timestamp(\"2027-01-01T00:00:00Z\")"}}]}`)
		}
	})
	api("GET /v1/projects/prod-app-1/serviceAccounts", `{"accounts":[{"email":"111-compute@developer.gserviceaccount.com","displayName":"Compute Engine default service account"}]}`)
	api("GET /v1/projects/data-lake-2/serviceAccounts", `{"accounts":[]}`)
	api("GET /v1/projects/prod-app-1/serviceAccounts/111-compute@developer.gserviceaccount.com/keys", `{"keys":[{"name":"projects/prod-app-1/serviceAccounts/x/keys/abc123","validAfterTime":"2024-01-01T00:00:00Z","validBeforeTime":"9999-12-31T23:59:59Z"}]}`)
	api("POST /v1/projects/prod-app-1/serviceAccounts/111-compute@developer.gserviceaccount.com:getIamPolicy", `{"bindings":[{"role":"roles/iam.serviceAccountTokenCreator","members":["user:dev@example.com"]}]}`)
	api("GET /compute/v1/projects/prod-app-1/aggregated/instances", `{"items":{"zones/europe-west1-b":{"instances":[{"id":"123","name":"web-1","zone":"https://x/zones/europe-west1-b","status":"RUNNING",
	  "machineType":"https://x/machineTypes/e2-small","networkInterfaces":[{"network":"https://x/global/networks/default","networkIP":"10.132.0.2","accessConfigs":[{"natIP":"34.76.1.2"}]}],
	  "tags":{"items":["http-server"]},"serviceAccounts":[{"email":"111-compute@developer.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}],
	  "metadata":{"items":[{"key":"enable-oslogin","value":"FALSE"},{"key":"serial-port-enable","value":"true"}]}}]},"zones/us-east1-b":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`)
	mux.HandleFunc("GET /compute/v1/projects/data-lake-2/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":403,"message":"Compute Engine API has not been used in project 333 before or it is disabled.","status":"PERMISSION_DENIED","details":[{"reason":"SERVICE_DISABLED"}]}}`)
	})
	api("GET /compute/v1/projects/prod-app-1/global/firewalls", `{"items":[{"name":"default-allow-ssh","network":"https://x/global/networks/default","direction":"INGRESS","priority":65534,
	  "allowed":[{"IPProtocol":"tcp","ports":["22"]}],"sourceRanges":["0.0.0.0/0"]},{"name":"allow-http","network":"https://x/global/networks/default","direction":"INGRESS",
	  "allowed":[{"IPProtocol":"tcp","ports":["80","443"]}],"sourceRanges":["0.0.0.0/0"],"targetTags":["http-server"]}]}`)
	var throttled int32
	mux.HandleFunc("GET /storage/v1/b", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("project") == "data-lake-2" {
			if atomic.AddInt32(&throttled, 1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			fmt.Fprint(w, `{"items":[{"name":"lake-raw","location":"EU","iamConfiguration":{"publicAccessPrevention":"inherited","uniformBucketLevelAccess":{"enabled":true}}},{"name":"lake-secret","location":"EU"}]}`)
			return
		}
		fmt.Fprint(w, `{}`)
	})
	api("GET /storage/v1/b/lake-raw/iam", `{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`)
	mux.HandleFunc("GET /storage/v1/b/lake-secret/iam", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"error":{"code":403,"message":"no storage.buckets.getIamPolicy","status":"PERMISSION_DENIED"}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &tokens
}

func endpoints(u string) Endpoints {
	return Endpoints{ResourceManager: u, Compute: u, Storage: u, IAM: u, Token: u + "/token", Metadata: u}
}

func TestCollect(t *testing.T) {
	key, pub := testKey(t)
	srv, tokens := fakeGoogle(t, pub)
	c, err := NewClient(Options{ServiceAccountKey: key, Endpoints: endpoints(srv.URL)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Projects) != 2 || s.Projects[0].Number != "111" || s.Identity != saEmail {
		t.Errorf("projects = %+v identity = %s", s.Projects, s.Identity)
	}
	if len(s.Folders) != 1 || s.Folders[0].Parent != "organizations/9" || len(s.Organizations) != 1 || s.Organizations[0].Domain != "example.com" {
		t.Errorf("hierarchy = %+v %+v", s.Folders, s.Organizations)
	}
	if len(s.Policies) != 3 { // org + two projects; the folder's is denied
		t.Errorf("policies = %+v", s.Policies)
	}
	for _, p := range s.Policies {
		if p.Resource == "projects/prod-app-1" && (len(p.Bindings) != 2 || !p.Bindings[1].Conditional) {
			t.Errorf("project policy = %+v", p)
		}
	}
	if len(s.ServiceAccounts) != 1 || len(s.ServiceAccounts[0].Keys) != 1 || s.ServiceAccounts[0].Keys[0].ID != "abc123" || len(s.ServiceAccounts[0].Bindings) != 1 {
		t.Errorf("service accounts = %+v", s.ServiceAccounts)
	}
	if len(s.Instances) != 1 {
		t.Fatalf("instances = %+v", s.Instances)
	}
	in := s.Instances[0]
	if in.Zone != "europe-west1-b" || in.ExternalIPs[0] != "34.76.1.2" || in.Networks[0] != "default" || in.OSLogin == nil || *in.OSLogin || !in.SerialPort || in.MachineType != "e2-small" {
		t.Errorf("instance = %+v", in)
	}
	if len(s.Firewalls) != 2 || s.Firewalls[0].Priority != 65534 || s.Firewalls[1].Priority != 1000 || s.Firewalls[1].TargetTags[0] != "http-server" {
		t.Errorf("firewalls = %+v", s.Firewalls)
	}
	if len(s.Buckets) != 2 || !s.Buckets[0].PolicyRead || len(s.Buckets[0].PublicRoles) != 1 || s.Buckets[1].PolicyRead || s.Buckets[1].PublicRoles != nil {
		t.Errorf("buckets (after a 429) = %+v", s.Buckets)
	}
	// The denied folder policy and bucket policy; the disabled Compute API is not an error.
	if len(s.Errors) != 2 || !strings.HasPrefix(s.Errors[0], "bucketPolicy projects/data-lake-2: lake-secret: PERMISSION_DENIED") || !strings.HasPrefix(s.Errors[1], "iamPolicy folders/22: PERMISSION_DENIED") {
		t.Errorf("errors = %q", s.Errors)
	}
	if *tokens != 1 {
		t.Errorf("token requests = %d, want 1 (cached; the key's token_uri is ignored)", *tokens)
	}

	// Only the configured project, through the metadata server.
	mc, _ := NewClient(Options{UseMetadata: true, Projects: []string{"prod-app-1"}, Endpoints: endpoints(srv.URL)})
	if s, err := mc.Collect(context.Background()); err != nil || len(s.Projects) != 1 || s.Identity != "vm-sa@audit-proj-1.iam.gserviceaccount.com" {
		t.Errorf("metadata: %v %+v", err, s)
	}
	// A key the token endpoint refuses.
	other, _ := testKey(t)
	bad, _ := NewClient(Options{ServiceAccountKey: other, Endpoints: endpoints(srv.URL)})
	if _, err := bad.Collect(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid_grant: Invalid JWT Signature.") {
		t.Errorf("wrong key: %v", err)
	}
}

func TestOptions(t *testing.T) {
	if _, err := NewClient(Options{}); err == nil {
		t.Error("no credentials accepted")
	}
	if _, err := NewClient(Options{ServiceAccountKey: []byte(`{"type":"authorized_user"}`)}); err == nil {
		t.Error("user credentials accepted")
	}
	if _, err := ParseProjects("prod-app-1, Bad_Project"); err == nil {
		t.Error("bad project accepted")
	}
	if p, err := ParseProjects(" prod-app-1 ,data-lake-2,"); err != nil || len(p) != 2 {
		t.Errorf("projects = %v %v", p, err)
	}
}
