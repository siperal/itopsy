// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEvaluate(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	closedAt := t0.Add(time.Hour)
	before, after := closedAt.Add(-time.Minute), closedAt.Add(time.Hour)

	cases := []struct {
		name               string
		state              string
		closed             bool
		present            bool
		checked, lastRound time.Time
		want               string
		comment, reopen    bool
		event              string
	}{
		{"open stays open", "open", false, true, after, before, "open", false, false, ""},
		{"open, finding gone", "open", false, false, after, before, "gone", true, false, ""},
		{"gone, detected again", "gone", false, true, after, before, "open", true, false, ""},
		{"closed and gone: verified", "open", true, false, after, before, "verified", true, false, "verified"},
		{"closed, no round since: waits", "open", true, true, after, before, "closed", false, false, ""},
		{"closed, round after close: regressed", "closed", true, true, after, after, "regressed", true, true, "regressed"},
		{"closed, snapshot older than round: waits", "closed", true, true, before, after, "closed", false, false, ""},
		{"verified, finding back after a round: regressed", "verified", true, true, after, after, "regressed", true, true, "regressed"},
		{"regressed stays regressed while closed", "regressed", true, true, after, after, "regressed", false, false, ""},
		{"regressed then reopened stays regressed", "regressed", false, true, after, after, "regressed", false, false, ""},
		{"verified is quiet", "verified", true, false, after, after, "verified", false, false, ""},
	}
	for _, c := range cases {
		tk := &Ticket{State: c.state, Closed: c.closed}
		if c.closed {
			tk.ClosedAt = &closedAt
		}
		st := evaluate(tk, c.present, c.checked, c.lastRound)
		if tk.State != c.want {
			t.Errorf("%s: state = %s, want %s", c.name, tk.State, c.want)
		}
		if (st != nil && st.comment != "") != c.comment {
			t.Errorf("%s: comment = %v", c.name, st)
		}
		if st != nil && (st.reopen != c.reopen || st.event != c.event) {
			t.Errorf("%s: step = %+v", c.name, st)
		}
	}
}

func TestAutoRule(t *testing.T) {
	r := AutoRule{Enabled: true, MinSeverity: "High", Categories: []string{"Vulnerability"}}
	if !r.matches(Finding{Severity: "Critical", Category: "Vulnerability"}) {
		t.Error("critical vulnerability not matched")
	}
	if r.matches(Finding{Severity: "Medium", Category: "Vulnerability"}) || r.matches(Finding{Severity: "High", Category: "Identity"}) {
		t.Error("matched outside the rule")
	}
}

// fakeJira keeps issues in memory: status, comments and transitions.
type fakeJira struct {
	mu       sync.Mutex
	n        int
	issues   map[string]string // key -> "open" | "done"
	comments map[string][]string
	created  []map[string]any
	reopened int
}

func (f *fakeJira) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	p := r.URL.Path
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == "GET" && (p == "/rest/api/2/myself" || p == "/rest/api/2/project/SEC"):
		_, _ = io.WriteString(w, `{}`)
	case r.Method == "POST" && p == "/rest/api/2/issue":
		f.n++
		key := "SEC-" + string(rune('0'+f.n))
		f.issues[key] = "open"
		f.created = append(f.created, body)
		_, _ = io.WriteString(w, `{"key":"`+key+`"}`)
	case r.Method == "GET" && strings.HasSuffix(p, "/transitions"):
		_, _ = io.WriteString(w, `{"transitions":[{"id":"3","name":"Reopen","to":{"statusCategory":{"key":"indeterminate"}}}]}`)
	case r.Method == "POST" && strings.HasSuffix(p, "/transitions"):
		f.issues[strings.Split(p, "/")[5]] = "open"
		f.reopened++
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "POST" && strings.HasSuffix(p, "/comment"):
		key := strings.Split(p, "/")[5]
		f.comments[key] = append(f.comments[key], body["body"].(string))
		_, _ = io.WriteString(w, `{}`)
	case r.Method == "GET" && strings.HasPrefix(p, "/rest/api/2/issue/"):
		key := strings.TrimPrefix(p, "/rest/api/2/issue/")
		cat, date := "new", ""
		if f.issues[key] == "done" {
			cat, date = "done", time.Now().UTC().Add(-time.Minute).Format(jiraTimeLayout)
		}
		_, _ = io.WriteString(w, `{"fields":{"status":{"name":"`+f.issues[key]+`","statusCategory":{"key":"`+cat+`"}},"resolutiondate":"`+date+`"}}`)
	default:
		http.Error(w, "{}", http.StatusNotFound)
	}
}

const jiraTimeLayout = "2006-01-02T15:04:05.000-0700"

func TestTicketFlow(t *testing.T) {
	jira := &fakeJira{issues: map[string]string{}, comments: map[string][]string{}}
	jsrv := httptest.NewServer(jira)
	defer jsrv.Close()

	var hookMu sync.Mutex
	var hooks []*http.Request
	var hookBodies [][]byte
	hsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hookMu.Lock()
		hooks, hookBodies = append(hooks, r), append(hookBodies, b)
		hookMu.Unlock()
	}))
	defer hsrv.Close()

	srv, err := New(Config{DataDir: t.TempDir(), AgentToken: "agent", AdminToken: "admin", SecretsKey: "k"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer admin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	waitIdle := srv.ticketWG.Wait

	// Configure Jira (Data Center) and a webhook.
	rec := do("PUT", "/api/v1/integrations/jira", map[string]any{
		"enabled": true, "url": jsrv.URL, "deployment": "datacenter", "project": "SEC",
		"secrets": map[string]string{"token": "pat"},
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "pat") {
		t.Fatalf("put jira: %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", "/api/v1/integrations/jira/test", nil); !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("test jira: %s", rec.Body)
	}
	rec = do("PUT", "/api/v1/integrations/webhook", map[string]any{
		"enabled": true, "events": []string{"verified", "regressed"},
		"secrets": map[string]string{"url": hsrv.URL, "secret": "hmac-key"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("put webhook: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/api/v1/integrations", nil); strings.Contains(rec.Body.String(), hsrv.URL) || strings.Contains(rec.Body.String(), "hmac-key") {
		t.Fatal("integration list exposes secrets")
	}

	finding := Finding{ID: "vuln:lodash@4.17.20", Title: "Vulnerable lodash", Severity: "High", Category: "Vulnerability",
		Affected: []string{"dev1"}, Remediation: []string{"Upgrade to 4.17.21"}}
	do("POST", "/api/v1/findings/snapshot", map[string]any{"findings": []Finding{finding}})
	waitIdle()

	// Manual ticket.
	rec = do("POST", "/api/v1/tickets", map[string]string{"findingId": finding.ID, "provider": "jira", "createdBy": "alice"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create ticket: %d %s", rec.Code, rec.Body)
	}
	if rec := do("POST", "/api/v1/tickets", map[string]string{"findingId": finding.ID, "provider": "jira"}); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate ticket: %d", rec.Code)
	}
	desc := jira.created[0]["fields"].(map[string]any)["description"].(string)
	if !strings.Contains(desc, "Upgrade to 4.17.21") || !strings.Contains(desc, "- dev1") {
		t.Errorf("description = %q", desc)
	}

	// Closed in Jira, finding gone in the next snapshot: verified.
	jira.mu.Lock()
	jira.issues["SEC-1"] = "done"
	jira.mu.Unlock()
	do("POST", "/api/v1/tickets/sync", nil)
	do("POST", "/api/v1/findings/snapshot", map[string]any{"findings": []Finding{}})
	waitIdle()
	tk := srv.tickets.list()[0]
	if tk.State != "verified" || !tk.Closed {
		t.Fatalf("after fix: %+v", tk)
	}
	if c := jira.comments["SEC-1"]; len(c) != 1 || !strings.Contains(c[0], "verified fixed") {
		t.Fatalf("comments = %v", c)
	}

	// The finding comes back after a collection round: regressed, reopened.
	now := time.Now().UTC()
	srv.store.addJob(&Job{ID: "j1", Kind: "agent", Status: "done", Created: now, Finished: &now})
	do("POST", "/api/v1/findings/snapshot", map[string]any{"findings": []Finding{finding}})
	waitIdle()
	tk = srv.tickets.list()[0]
	if tk.State != "regressed" || tk.Closed || jira.reopened != 1 {
		t.Fatalf("after regression: %+v reopened=%d", tk, jira.reopened)
	}

	// Webhooks: verified and regressed, signed.
	deadline := time.Now().Add(5 * time.Second)
	for {
		hookMu.Lock()
		n := len(hooks)
		hookMu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	hookMu.Lock()
	defer hookMu.Unlock()
	if len(hooks) != 2 {
		t.Fatalf("webhooks = %d", len(hooks))
	}
	events := map[string]bool{}
	for i, r := range hooks {
		events[r.Header.Get("X-Itopsy-Event")] = true
		m := hmac.New(sha256.New, []byte("hmac-key"))
		m.Write(hookBodies[i])
		if r.Header.Get("X-Itopsy-Signature") != "sha256="+hex.EncodeToString(m.Sum(nil)) {
			t.Error("bad webhook signature")
		}
	}
	if !events["verified"] || !events["regressed"] {
		t.Errorf("webhook events = %v", events)
	}
}

func TestAutoCreateRespectsCap(t *testing.T) {
	jira := &fakeJira{issues: map[string]string{}, comments: map[string][]string{}}
	jsrv := httptest.NewServer(jira)
	defer jsrv.Close()
	srv, _ := New(Config{DataDir: t.TempDir(), AdminToken: "admin", SecretsKey: "k"}, nil)
	_ = srv.secrets.Set("jira", "token", "pat")
	c := IntegrationConfig{ID: "jira", Enabled: true, URL: jsrv.URL, Deployment: "datacenter", Project: "SEC",
		Auto: AutoRule{Enabled: true, MinSeverity: "High", MaxPerDay: 2}}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	_ = srv.integrations.put(c)

	fs := []Finding{
		{ID: "a", Title: "A", Severity: "Medium"},
		{ID: "b", Title: "B", Severity: "High"},
		{ID: "c", Title: "C", Severity: "Critical"},
		{ID: "d", Title: "D", Severity: "High"},
	}
	snap, _, _ := srv.snapshots.Add(fs, nil, time.Now())
	srv.onSnapshot(nil, snap, true)
	srv.ticketWG.Wait()
	got := map[string]bool{}
	for _, tk := range srv.tickets.list() {
		got[tk.FindingID] = true
	}
	if len(got) != 2 || !got["c"] || got["a"] {
		t.Fatalf("auto tickets = %v (want the critical one first, cap 2, no medium)", got)
	}
}
