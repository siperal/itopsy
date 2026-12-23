// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSchedule(t *testing.T) {
	loc := time.FixedZone("TRT", 3*3600)
	// Wednesday 2026-12-16 10:30 local.
	now := time.Date(2026, 12, 16, 10, 30, 0, 0, loc)
	daily := IntegrationConfig{Frequency: "daily", Hour: 7}
	if got := lastOccurrence(daily, now); !got.Equal(time.Date(2026, 12, 16, 7, 0, 0, 0, loc)) {
		t.Errorf("daily = %v", got)
	}
	if got := lastOccurrence(IntegrationConfig{Frequency: "daily", Hour: 11}, now); got.Day() != 15 {
		t.Errorf("daily later today = %v", got)
	}
	weekly := IntegrationConfig{Frequency: "weekly", Weekday: 1, Hour: 7} // Mondays
	if got := lastOccurrence(weekly, now); !got.Equal(time.Date(2026, 12, 14, 7, 0, 0, 0, loc)) {
		t.Errorf("weekly = %v", got)
	}
	if got := nextOccurrence(weekly, now); !got.Equal(time.Date(2026, 12, 21, 7, 0, 0, 0, loc)) {
		t.Errorf("next weekly = %v", got)
	}

	at := func(h, m int) time.Time { return time.Date(2026, 12, 16, h, m, 0, 0, loc) }
	if !reportDue(daily, reportState{}, at(7, 1)) {
		t.Error("not due right after the scheduled time")
	}
	if reportDue(daily, reportState{LastSent: at(7, 1)}, at(7, 5)) {
		t.Error("due twice")
	}
	if reportDue(daily, reportState{}, at(9, 30)) {
		t.Error("due after the catch-up window")
	}
	if !reportDue(daily, reportState{LastSent: at(7, 1).AddDate(0, 0, -1)}, at(8, 0)) {
		t.Error("not due the next day")
	}
}

func TestDiffCounts(t *testing.T) {
	got := DiffCounts(map[string]int{"Host": 4, "User": 10, "Device": 1}, map[string]int{"Host": 9, "User": 10, "Component": 2})
	if len(got) != 3 || got[0].Label != "Host" || got[0].After != 9 {
		t.Fatalf("diff = %+v", got)
	}
	for _, c := range got {
		if c.Label == "User" {
			t.Error("unchanged label listed")
		}
	}
}

func TestBuildReport(t *testing.T) {
	since := &Snapshot{Taken: time.Now().Add(-24 * time.Hour), Counts: map[string]int{"Host": 3},
		Findings: []Finding{{ID: "old", Title: "Old issue", Severity: "Medium"}, {ID: "keep", Title: "Kept", Severity: "Critical", Affected: []string{"a"}}}}
	cur := &Snapshot{Counts: map[string]int{"Host": 5},
		Findings: []Finding{
			{ID: "keep", Title: "Kept", Severity: "Critical", Affected: []string{"a"}, Remediation: []string{"Patch it"}},
			{ID: "new", Title: `<script>alert(1)</script>`, Severity: "High", Affected: []string{"x", "y"}},
			{ID: "low", Title: "Minor", Severity: "Low"},
		}}
	tickets := []Ticket{{State: "regressed", Key: "SEC-1", Title: "Kept", URL: "https://jira/browse/SEC-1"}, {State: "open"}}
	d := buildReport(cur, since, tickets, "High", "https://itopsy.example.com/", time.Now())

	if d.Subject() != "Itopsy report: 3 findings (1 critical, 1 high), 2 new" {
		t.Errorf("subject = %q", d.Subject())
	}
	if len(d.New) != 2 || len(d.Resolved) != 1 || len(d.Top) != 2 || len(d.Inventory) != 1 || len(d.Regressed) != 1 {
		t.Fatalf("report = %+v", d)
	}
	html, err := d.html()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Error("finding title not escaped")
	}
	for _, want := range []string{"Patch it", "3 → 5", "https://itopsy.example.com/mitigations", "SEC-1"} {
		if !strings.Contains(html, want) {
			t.Errorf("html lacks %q", want)
		}
	}
	if txt := d.text(); !strings.Contains(txt, "+ [High]") || !strings.Contains(txt, "resolved: Old issue") {
		t.Errorf("text = %s", txt)
	}
	// First report: no change section.
	if first := buildReport(cur, nil, nil, "High", "", time.Now()); first.Since != "" || first.New != nil {
		t.Errorf("first report = %+v", first)
	}
}

// fakeSMTP accepts one connection at a time and records messages. It does not
// offer STARTTLS unless told to claim it.
type fakeSMTP struct {
	ln       net.Listener
	mu       sync.Mutex
	rcpts    []string
	data     []string
	starttls bool
}

func newFakeSMTP(t *testing.T) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	w("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			if f.starttls {
				w("250-fake")
				w("250-STARTTLS")
				w("250 AUTH PLAIN")
			} else {
				w("250-fake")
				w("250 AUTH PLAIN")
			}
		case strings.HasPrefix(cmd, "AUTH"):
			w("235 ok")
		case strings.HasPrefix(cmd, "MAIL"):
			w("250 ok")
		case strings.HasPrefix(cmd, "RCPT"):
			f.mu.Lock()
			f.rcpts = append(f.rcpts, strings.Trim(strings.TrimSpace(line)[8:], "<>"))
			f.mu.Unlock()
			w("250 ok")
		case cmd == "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = append(f.data, b.String())
			f.mu.Unlock()
			w("250 queued")
		case cmd == "QUIT":
			w("221 bye")
			return
		default:
			w("250 ok")
		}
	}
}

func TestSendMailRequiresStartTLS(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := SMTPConfig{Host: "127.0.0.1", Port: f.port(), From: "itopsy@example.com"} // TLS "" = starttls
	err := sendMail(context.Background(), cfg, []string{"a@example.com"}, []byte("x"))
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v", err)
	}
}

func TestReportEndToEnd(t *testing.T) {
	f := newFakeSMTP(t)
	srv, err := New(Config{DataDir: t.TempDir(), AdminToken: "admin", SecretsKey: "k", PublicURL: "https://itopsy.example.com",
		SMTP: SMTPConfig{Host: "127.0.0.1", Port: f.port(), From: "Itopsy <itopsy@example.com>", TLS: "none", Username: "u", Password: "p"}}, nil)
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
	if rec := do("PUT", "/api/v1/integrations/report", map[string]any{"enabled": true, "recipients": []string{"not an address"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid recipient accepted: %d", rec.Code)
	}
	if rec := do("PUT", "/api/v1/integrations/report", map[string]any{"enabled": true, "recipients": []string{"Sec Team <sec@example.com>", "ciso@example.com"}, "frequency": "daily", "hour": 7}); rec.Code != http.StatusOK {
		t.Fatalf("put report: %d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/api/v1/report/preview", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("preview without findings: %d", rec.Code)
	}
	do("POST", "/api/v1/findings/snapshot", map[string]any{"findings": []Finding{{ID: "a", Title: "Kerberoastable accounts", Severity: "Critical", Affected: []string{"svc"}}}, "counts": map[string]int{"User": 9}})
	srv.ticketWG.Wait()

	if rec := do("GET", "/api/v1/report/preview", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Kerberoastable accounts") {
		t.Fatalf("preview: %d", rec.Code)
	}
	rec := do("POST", "/api/v1/integrations/report/test", nil)
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("send: %s", rec.Body)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.data) != 1 || strings.Join(f.rcpts, ",") != "sec@example.com,ciso@example.com" {
		t.Fatalf("mail: rcpts=%v n=%d", f.rcpts, len(f.data))
	}
	msg := f.data[0]
	for _, want := range []string{"Subject: Itopsy report: 1 findings (1 critical)", "multipart/alternative", "text/html", "Kerberoastable accounts"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q", want)
		}
	}
	st := srv.reports.get()
	if st.LastSent.IsZero() || st.LastSnapshot == "" {
		t.Errorf("state = %+v", st)
	}
	var status map[string]any
	_ = json.Unmarshal(do("GET", "/api/v1/report/status", nil).Body.Bytes(), &status)
	if status["smtpConfigured"] != true || status["next"] == nil {
		t.Errorf("status = %v", status)
	}
}

func TestCountChangeStoresSnapshot(t *testing.T) {
	s, _ := openSnapshotStore(t.TempDir())
	now := time.Now()
	fs := []Finding{{ID: "a", Severity: "High"}}
	s.Add(fs, map[string]int{"Host": 1}, now)
	if _, stored, _ := s.Add([]Finding{{ID: "a", Severity: "High"}}, map[string]int{"Host": 2}, now.Add(time.Second)); !stored {
		t.Fatal("inventory change not stored")
	}
}
