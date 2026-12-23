// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package ticketing

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// JiraConfig covers Jira Cloud (REST v3, email + API token, ADF descriptions)
// and Jira Data Center / Server (REST v2, personal access token).
type JiraConfig struct {
	URL        string
	Deployment string // "cloud" | "datacenter"
	Email      string // Cloud only
	Token      string // Cloud: API token; Data Center: personal access token
	Project    string // project key
	IssueType  string // e.g. "Task", "Bug"
	Labels     []string
	// Priorities maps Itopsy severities to Jira priority names. Empty: no
	// priority is sent (projects whose create screen has no priority field).
	Priorities map[string]string
	// ReopenTransition is the name of the transition that reopens an issue.
	// Empty: the first transition that leads out of the "done" category.
	ReopenTransition string
}

type Jira struct {
	cfg JiraConfig
	c   client
	api string // "/rest/api/3" or "/rest/api/2"
}

func NewJira(cfg JiraConfig, hc *http.Client) (*Jira, error) {
	if cfg.URL == "" || cfg.Token == "" || cfg.Project == "" {
		return nil, errors.New("jira: URL, token and project are required")
	}
	if cfg.IssueType == "" {
		cfg.IssueType = "Task"
	}
	j := &Jira{cfg: cfg}
	switch cfg.Deployment {
	case "cloud":
		if cfg.Email == "" {
			return nil, errors.New("jira cloud: the account email is required")
		}
		j.api = "/rest/api/3"
		j.c = newClient(cfg.URL, func(r *http.Request) { r.SetBasicAuth(cfg.Email, cfg.Token) }, hc)
	case "datacenter":
		j.api = "/rest/api/2"
		j.c = newClient(cfg.URL, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cfg.Token) }, hc)
	default:
		return nil, errors.New(`jira: deployment must be "cloud" or "datacenter"`)
	}
	return j, nil
}

func (j *Jira) Kind() string { return "jira" }

func (j *Jira) Test(ctx context.Context) error {
	if err := j.c.do(ctx, "GET", j.api+"/myself", nil, nil); err != nil {
		return err
	}
	return j.c.do(ctx, "GET", j.api+"/project/"+url.PathEscape(j.cfg.Project), nil, nil)
}

func (j *Jira) Create(ctx context.Context, is Issue) (Ref, error) {
	labels := append([]string{}, j.cfg.Labels...)
	labels = append(labels, is.Labels...)
	if is.DedupeKey != "" {
		labels = append(labels, is.DedupeKey)
	}
	fields := map[string]any{
		"project":   map[string]string{"key": j.cfg.Project},
		"issuetype": map[string]string{"name": j.cfg.IssueType},
		"summary":   truncate(is.Summary, 250),
		"labels":    jiraLabels(labels),
	}
	if j.api == "/rest/api/3" {
		fields["description"] = adf(is.Sections)
	} else {
		fields["description"] = truncate(is.Text(), 30000)
	}
	if p := j.cfg.Priorities[is.Severity]; p != "" {
		fields["priority"] = map[string]string{"name": p}
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := j.c.do(ctx, "POST", j.api+"/issue", map[string]any{"fields": fields}, &out); err != nil {
		return Ref{}, err
	}
	return Ref{ID: out.Key, Key: out.Key, URL: j.c.base + "/browse/" + out.Key}, nil
}

// Jira timestamps: 2026-12-18T10:00:00.000+0000
const jiraTime = "2006-01-02T15:04:05.000-0700"

func (j *Jira) Status(ctx context.Context, key string) (Status, error) {
	var out struct {
		Fields struct {
			Status struct {
				Name           string `json:"name"`
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"status"`
			ResolutionDate string `json:"resolutiondate"`
		} `json:"fields"`
	}
	if err := j.c.do(ctx, "GET", j.api+"/issue/"+url.PathEscape(key)+"?fields=status,resolutiondate", nil, &out); err != nil {
		return Status{}, err
	}
	st := Status{Name: out.Fields.Status.Name, Closed: out.Fields.Status.StatusCategory.Key == "done"}
	if t, err := time.Parse(jiraTime, out.Fields.ResolutionDate); err == nil {
		st.ClosedAt = t.UTC()
	}
	return st, nil
}

func (j *Jira) Comment(ctx context.Context, key, text string) error {
	var body any = map[string]any{"body": text}
	if j.api == "/rest/api/3" {
		body = map[string]any{"body": adf([]Section{{Lines: strings.Split(text, "\n")}})}
	}
	return j.c.do(ctx, "POST", j.api+"/issue/"+url.PathEscape(key)+"/comment", body, nil)
}

func (j *Jira) Reopen(ctx context.Context, key string) error {
	var out struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			To   struct {
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"to"`
		} `json:"transitions"`
	}
	path := j.api + "/issue/" + url.PathEscape(key) + "/transitions"
	if err := j.c.do(ctx, "GET", path, nil, &out); err != nil {
		return err
	}
	id := ""
	for _, t := range out.Transitions {
		if j.cfg.ReopenTransition != "" {
			if strings.EqualFold(t.Name, j.cfg.ReopenTransition) {
				id = t.ID
				break
			}
		} else if t.To.StatusCategory.Key != "done" {
			id = t.ID
			break
		}
	}
	if id == "" {
		return errors.New("jira: no transition reopens this issue")
	}
	return j.c.do(ctx, "POST", path, map[string]any{"transition": map[string]string{"id": id}}, nil)
}

// jiraLabels makes labels valid: Jira labels cannot contain spaces.
func jiraLabels(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, l := range in {
		l = strings.Join(strings.Fields(l), "-")
		if l != "" && !seen[l] && len(l) <= 255 {
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// adf renders sections as an Atlassian Document Format document (Jira Cloud).
func adf(sections []Section) map[string]any {
	text := func(s string, strong bool) map[string]any {
		n := map[string]any{"type": "text", "text": s}
		if strong {
			n["marks"] = []map[string]string{{"type": "strong"}}
		}
		return n
	}
	content := []map[string]any{}
	for _, s := range sections {
		if s.Title != "" {
			content = append(content, map[string]any{"type": "paragraph", "content": []any{text(s.Title, true)}})
		}
		var items []any
		flush := func() {
			if len(items) > 0 {
				content = append(content, map[string]any{"type": "bulletList", "content": items})
				items = nil
			}
		}
		for _, l := range s.Lines {
			if strings.TrimSpace(l) == "" {
				continue
			}
			if rest, ok := strings.CutPrefix(l, "- "); ok {
				items = append(items, map[string]any{"type": "listItem", "content": []any{
					map[string]any{"type": "paragraph", "content": []any{text(rest, false)}},
				}})
				continue
			}
			flush()
			content = append(content, map[string]any{"type": "paragraph", "content": []any{text(l, false)}})
		}
		flush()
	}
	return map[string]any{"type": "doc", "version": 1, "content": content}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - 1
	for cut > 0 && (s[cut]&0xC0) == 0x80 { // do not split a UTF-8 sequence
		cut--
	}
	return s[:cut] + "…"
}
