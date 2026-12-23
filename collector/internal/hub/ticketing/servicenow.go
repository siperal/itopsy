// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package ticketing

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// ServiceNowConfig works with any instance through the Table API.
type ServiceNowConfig struct {
	URL string
	// Basic authentication, or a bearer Token (OAuth access token) instead.
	Username, Password string
	Token              string
	// Table: "incident" (default), or e.g. "sn_vul_vulnerable_item" where
	// Vulnerability Response is installed.
	Table           string
	AssignmentGroup string // sys_id or name
	Category        string
	// ReopenState is the state value a reopened record gets ("2", In
	// Progress, for incidents). Empty: reopening is not attempted.
	ReopenState string
}

type ServiceNow struct {
	cfg ServiceNowConfig
	c   client
}

var tableName = regexp.MustCompile(`^[a-z0-9_]{1,80}$`)

func NewServiceNow(cfg ServiceNowConfig, hc *http.Client) (*ServiceNow, error) {
	if cfg.URL == "" {
		return nil, errors.New("servicenow: URL is required")
	}
	if cfg.Table == "" {
		cfg.Table = "incident"
	}
	if !tableName.MatchString(cfg.Table) {
		return nil, errors.New("servicenow: invalid table name")
	}
	var auth func(*http.Request)
	switch {
	case cfg.Token != "":
		auth = func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cfg.Token) }
	case cfg.Username != "" && cfg.Password != "":
		auth = func(r *http.Request) { r.SetBasicAuth(cfg.Username, cfg.Password) }
	default:
		return nil, errors.New("servicenow: a username and password, or a token, is required")
	}
	return &ServiceNow{cfg: cfg, c: newClient(cfg.URL, auth, hc)}, nil
}

func (s *ServiceNow) Kind() string { return "servicenow" }

func (s *ServiceNow) table() string { return "/api/now/table/" + s.cfg.Table }

func (s *ServiceNow) Test(ctx context.Context) error {
	return s.c.do(ctx, "GET", s.table()+"?sysparm_limit=1&sysparm_fields=sys_id", nil, nil)
}

// Urgency and impact per severity (1 = high, 3 = low); priority follows from them.
var snowLevels = map[string][2]string{
	"Critical": {"1", "1"},
	"High":     {"1", "2"},
	"Medium":   {"2", "2"},
	"Low":      {"3", "3"},
}

func (s *ServiceNow) Create(ctx context.Context, is Issue) (Ref, error) {
	rec := map[string]any{
		"short_description":   truncate(is.Summary, 160),
		"description":         truncate(is.Text(), 30000),
		"correlation_id":      is.DedupeKey,
		"correlation_display": "Itopsy",
	}
	lv, ok := snowLevels[is.Severity]
	if !ok {
		lv = [2]string{"3", "3"}
	}
	rec["urgency"], rec["impact"] = lv[0], lv[1]
	if s.cfg.AssignmentGroup != "" {
		rec["assignment_group"] = s.cfg.AssignmentGroup
	}
	if s.cfg.Category != "" {
		rec["category"] = s.cfg.Category
	}
	var out struct {
		Result struct {
			SysID  string `json:"sys_id"`
			Number string `json:"number"`
		} `json:"result"`
	}
	if err := s.c.do(ctx, "POST", s.table()+"?sysparm_fields=sys_id,number", rec, &out); err != nil {
		return Ref{}, err
	}
	if out.Result.SysID == "" {
		return Ref{}, errors.New("servicenow: no sys_id in the answer")
	}
	key := out.Result.Number
	if key == "" {
		key = out.Result.SysID
	}
	return Ref{
		ID:  out.Result.SysID,
		Key: key,
		URL: s.c.base + "/nav_to.do?uri=" + url.QueryEscape(s.cfg.Table+".do?sys_id="+out.Result.SysID),
	}, nil
}

type snowField struct {
	Value   string `json:"value"`
	Display string `json:"display_value"`
}

// ServiceNow returns date-times in UTC when asked for values.
const snowTime = "2006-01-02 15:04:05"

func (s *ServiceNow) Status(ctx context.Context, sysID string) (Status, error) {
	var out struct {
		Result struct {
			State      snowField `json:"state"`
			Active     snowField `json:"active"`
			ClosedAt   snowField `json:"closed_at"`
			ResolvedAt snowField `json:"resolved_at"`
		} `json:"result"`
	}
	path := s.table() + "/" + url.PathEscape(sysID) + "?sysparm_display_value=all&sysparm_fields=state,active,closed_at,resolved_at"
	if err := s.c.do(ctx, "GET", path, nil, &out); err != nil {
		return Status{}, err
	}
	r := out.Result
	st := Status{Name: r.State.Display, Closed: r.Active.Value == "false"}
	if st.Name == "" {
		st.Name = r.State.Value
	}
	for _, f := range []snowField{r.ResolvedAt, r.ClosedAt} {
		if t, err := time.Parse(snowTime, f.Value); err == nil {
			st.ClosedAt = t.UTC()
			break
		}
	}
	return st, nil
}

func (s *ServiceNow) Comment(ctx context.Context, sysID, text string) error {
	return s.c.do(ctx, "PATCH", s.table()+"/"+url.PathEscape(sysID)+"?sysparm_fields=sys_id", map[string]string{"work_notes": text}, nil)
}

func (s *ServiceNow) Reopen(ctx context.Context, sysID string) error {
	if s.cfg.ReopenState == "" {
		return errors.New("servicenow: reopening is not configured (reopen state)")
	}
	return s.c.do(ctx, "PATCH", s.table()+"/"+url.PathEscape(sysID)+"?sysparm_fields=sys_id", map[string]string{"state": s.cfg.ReopenState}, nil)
}
