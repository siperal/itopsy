// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEntraConnector(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin", SecretsKey: "k"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.ticketWG.Wait)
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

	if code, _ := do("PUT", "/api/v1/integrations/entra", `{"enabled": true, "tenant": "-x", "appId": "nope"}`); code != http.StatusBadRequest {
		t.Errorf("bad tenant accepted: %d", code)
	}
	const appID = "11111111-2222-3333-4444-555555555555"
	if code, out := do("PUT", "/api/v1/integrations/entra", `{"enabled": true, "tenant": "corp.onmicrosoft.com", "appId": "`+appID+`", "secrets": {"secret": "s3cret"}}`); code != http.StatusOK {
		t.Fatalf("put: %d %v", code, out)
	} else if out["intervalHours"] != float64(24) {
		t.Errorf("default interval = %v", out["intervalHours"])
	}

	// No azurehound on the hub yet.
	t.Setenv("PATH", t.TempDir())
	if _, out := do("POST", "/api/v1/integrations/entra/test", ""); out["ok"] != false || !strings.Contains(out["error"].(string), "not installed") {
		t.Errorf("test without the tool = %v", out)
	}

	// A fake azurehound on PATH, and a fake runner that writes an export.
	bin := filepath.Join(os.Getenv("PATH"), "azurehound")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	export, err := os.ReadFile("../azure/testdata/azurehound.json")
	if err != nil {
		t.Fatal(err)
	}
	var gotArgs, gotEnv []string
	srv.run = func(ctx context.Context, program string, args, env []string) error {
		gotArgs, gotEnv = args, env
		return os.WriteFile(args[slices.Index(args, "-o")+1], export, 0o600)
	}
	t.Setenv("ITOPSY_ADMIN_TOKEN", "must-not-leak")
	if _, out := do("POST", "/api/v1/integrations/entra/test", ""); out["ok"] != true {
		t.Errorf("test = %v", out)
	}
	if code, out := do("POST", "/api/v1/connectors/entra/run", ""); code != http.StatusAccepted {
		t.Fatalf("run: %d %v", code, out)
	}
	srv.ticketWG.Wait()
	if strings.Contains(strings.Join(gotArgs, " "), "s3cret") {
		t.Errorf("secret on the command line: %v", gotArgs)
	}
	if !slices.Contains(gotEnv, "AZUREHOUND_SECRET=s3cret") || slices.ContainsFunc(gotEnv, func(e string) bool { return strings.HasPrefix(e, "ITOPSY_") }) {
		t.Errorf("env = %v", gotEnv)
	}
	if want := "list az-ad -t corp.onmicrosoft.com -a " + appID + " -o"; !strings.HasPrefix(strings.Join(gotArgs, " "), want) {
		t.Errorf("args = %v", gotArgs)
	}
	st := srv.connectors.get("entra")
	if st.Running || st.LastError != "" || st.LastJob == "" {
		t.Fatalf("state = %+v", st)
	}
	select {
	case j := <-srv.queue:
		if j.Kind != "connector" || j.Source != "entra" || j.ID != st.LastJob {
			t.Errorf("job = %+v", j)
		}
		raw, err := os.ReadFile(filepath.Join(j.dir, "azure", "azurehound.json"))
		if err != nil || !bytes.Equal(raw, export) {
			t.Errorf("job export: %v", err)
		}
	default:
		t.Fatal("no job queued")
	}
	if _, out := do("GET", "/api/v1/connectors", ""); out["connectors"].(map[string]any)["entra"].(map[string]any)["lastJob"] != st.LastJob {
		t.Errorf("connectors = %v", out)
	}

	// A failing run records its error and queues nothing.
	srv.run = func(context.Context, string, []string, []string) error {
		return errors.New("AADSTS7000215: invalid client secret")
	}
	if code, _ := do("POST", "/api/v1/connectors/entra/run", ""); code != http.StatusAccepted {
		t.Fatalf("second run: %d", code)
	}
	srv.ticketWG.Wait()
	if st := srv.connectors.get("entra"); !strings.Contains(st.LastError, "AADSTS7000215") || st.LastJob != "" {
		t.Errorf("state after failure = %+v", st)
	}
	if len(srv.queue) != 0 {
		t.Error("failed run queued a job")
	}
	if !srv.connectors.get("entra").LastRun.After(time.Now().Add(-time.Minute)) {
		t.Error("last run not recorded")
	}
}
