// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package ticketing

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type recorded struct {
	method, path, auth string
	body               map[string]any
}

// fake answers requests by "METHOD path" (path without query).
func fake(t *testing.T, routes map[string]string, got *[]recorded) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		*got = append(*got, recorded{r.Method, r.URL.Path, r.Header.Get("Authorization"), body})
		ans, ok := routes[r.Method+" "+r.URL.Path]
		if !ok {
			http.Error(w, `{"errorMessages":["not found"]}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, ans)
	}))
	t.Cleanup(srv.Close)
	return srv
}

var issue = Issue{
	Summary:   "Vulnerable lodash 4.17.20",
	Severity:  "High",
	Sections:  []Section{{Title: "Affected", Lines: []string{"- dev1", "- dev2"}}, {Lines: []string{"Upgrade."}}},
	Labels:    []string{"itopsy"},
	DedupeKey: "itopsy-abc123",
}

func TestJiraCloud(t *testing.T) {
	var got []recorded
	srv := fake(t, map[string]string{
		"POST /rest/api/3/issue":                   `{"key":"SEC-7"}`,
		"GET /rest/api/3/issue/SEC-7":              `{"fields":{"status":{"name":"Done","statusCategory":{"key":"done"}},"resolutiondate":"2026-12-18T10:00:00.000+0000"}}`,
		"GET /rest/api/3/issue/SEC-7/transitions":  `{"transitions":[{"id":"31","name":"Close","to":{"statusCategory":{"key":"done"}}},{"id":"11","name":"Reopen","to":{"statusCategory":{"key":"new"}}}]}`,
		"POST /rest/api/3/issue/SEC-7/transitions": ``,
		"POST /rest/api/3/issue/SEC-7/comment":     `{}`,
	}, &got)
	j, err := NewJira(JiraConfig{URL: srv.URL, Deployment: "cloud", Email: "a@b.c", Token: "tok", Project: "SEC",
		Priorities: map[string]string{"High": "High"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ref, err := j.Create(ctx, issue)
	if err != nil || ref.Key != "SEC-7" || ref.URL != srv.URL+"/browse/SEC-7" {
		t.Fatalf("Create = %+v, %v", ref, err)
	}
	fields := got[0].body["fields"].(map[string]any)
	if desc := fields["description"].(map[string]any); desc["type"] != "doc" {
		t.Errorf("cloud description is not ADF: %v", desc)
	}
	if fields["priority"].(map[string]any)["name"] != "High" {
		t.Errorf("priority = %v", fields["priority"])
	}
	if labels := fields["labels"].([]any); len(labels) != 2 || labels[1] != "itopsy-abc123" {
		t.Errorf("labels = %v", labels)
	}
	if !strings.HasPrefix(got[0].auth, "Basic ") {
		t.Errorf("auth = %q", got[0].auth)
	}

	st, err := j.Status(ctx, "SEC-7")
	if err != nil || !st.Closed || !st.ClosedAt.Equal(time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	if err := j.Reopen(ctx, "SEC-7"); err != nil {
		t.Fatal(err)
	}
	last := got[len(got)-1]
	if last.body["transition"].(map[string]any)["id"] != "11" {
		t.Errorf("reopen used transition %v", last.body)
	}
	if err := j.Comment(ctx, "SEC-7", "verified"); err != nil {
		t.Fatal(err)
	}
}

func TestJiraDataCenter(t *testing.T) {
	var got []recorded
	srv := fake(t, map[string]string{"POST /rest/api/2/issue": `{"key":"OPS-1"}`}, &got)
	j, err := NewJira(JiraConfig{URL: srv.URL + "/", Deployment: "datacenter", Token: "pat", Project: "OPS"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Create(context.Background(), issue); err != nil {
		t.Fatal(err)
	}
	fields := got[0].body["fields"].(map[string]any)
	if _, ok := fields["description"].(string); !ok {
		t.Errorf("data center description should be text: %v", fields["description"])
	}
	if _, ok := fields["priority"]; ok {
		t.Error("priority sent without a mapping")
	}
	if got[0].auth != "Bearer pat" {
		t.Errorf("auth = %q", got[0].auth)
	}
}

func TestJiraErrors(t *testing.T) {
	var got []recorded
	srv := fake(t, map[string]string{}, &got)
	j, _ := NewJira(JiraConfig{URL: srv.URL, Deployment: "datacenter", Token: "x", Project: "P"}, nil)
	err := j.Test(context.Background())
	if !IsNotFound(err) || !strings.Contains(err.Error(), "404") {
		t.Fatalf("err = %v", err)
	}
	if _, err := NewJira(JiraConfig{URL: "u", Deployment: "cloud", Token: "t", Project: "P"}, nil); err == nil {
		t.Error("cloud without email accepted")
	}
}

func TestServiceNow(t *testing.T) {
	var got []recorded
	srv := fake(t, map[string]string{
		"POST /api/now/table/incident":      `{"result":{"sys_id":"abc","number":"INC0010001"}}`,
		"GET /api/now/table/incident/abc":   `{"result":{"state":{"value":"7","display_value":"Closed"},"active":{"value":"false","display_value":"false"},"closed_at":{"value":"2026-12-18 09:30:00","display_value":"18.12.2026 12:30"},"resolved_at":{"value":"","display_value":""}}}`,
		"PATCH /api/now/table/incident/abc": `{"result":{"sys_id":"abc"}}`,
	}, &got)
	s, err := NewServiceNow(ServiceNowConfig{URL: srv.URL, Username: "u", Password: "p", AssignmentGroup: "SecOps", ReopenState: "2"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ref, err := s.Create(ctx, issue)
	if err != nil || ref.ID != "abc" || ref.Key != "INC0010001" || !strings.Contains(ref.URL, "sys_id%3Dabc") {
		t.Fatalf("Create = %+v, %v", ref, err)
	}
	b := got[0].body
	if b["urgency"] != "1" || b["impact"] != "2" || b["correlation_id"] != "itopsy-abc123" || b["assignment_group"] != "SecOps" {
		t.Errorf("record = %v", b)
	}
	st, err := s.Status(ctx, "abc")
	if err != nil || !st.Closed || st.Name != "Closed" || !st.ClosedAt.Equal(time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)) {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	if err := s.Reopen(ctx, "abc"); err != nil {
		t.Fatal(err)
	}
	if got[len(got)-1].body["state"] != "2" {
		t.Errorf("reopen body = %v", got[len(got)-1].body)
	}
	if err := s.Comment(ctx, "abc", "note"); err != nil || got[len(got)-1].body["work_notes"] != "note" {
		t.Fatalf("comment: %v %v", err, got[len(got)-1].body)
	}
	if _, err := NewServiceNow(ServiceNowConfig{URL: "u", Username: "u", Password: "p", Table: "incident;drop"}, nil); err == nil {
		t.Error("invalid table accepted")
	}
}

func TestADFLists(t *testing.T) {
	doc := adf([]Section{{Title: "T", Lines: []string{"intro", "- a", "- b", "after"}}})
	content := doc["content"].([]map[string]any)
	kinds := []string{}
	for _, c := range content {
		kinds = append(kinds, c["type"].(string))
	}
	if strings.Join(kinds, ",") != "paragraph,paragraph,bulletList,paragraph" {
		t.Fatalf("kinds = %v", kinds)
	}
}
