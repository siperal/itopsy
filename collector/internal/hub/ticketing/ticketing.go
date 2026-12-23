// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

// Package ticketing creates and follows tickets in external trackers (Jira,
// ServiceNow) for Itopsy findings. It knows nothing about findings or the
// hub: it turns an Issue into a ticket and reports the ticket's status.
package ticketing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Issue is what a ticket is created from.
type Issue struct {
	Summary  string
	Severity string // Critical | High | Medium | Low | Negligible | Unknown
	// Sections of the description, in order. Lines starting with "- " are list items.
	Sections []Section
	Labels   []string
	// DedupeKey identifies the finding across tickets (Jira label, ServiceNow correlation_id).
	DedupeKey string
}

type Section struct {
	Title string
	Lines []string
}

// Text renders the issue description as plain text.
func (i Issue) Text() string {
	var b strings.Builder
	for n, s := range i.Sections {
		if n > 0 {
			b.WriteString("\n")
		}
		if s.Title != "" {
			b.WriteString(s.Title + "\n")
		}
		for _, l := range s.Lines {
			b.WriteString(l + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// Ref identifies a created ticket.
type Ref struct {
	ID  string `json:"id"`  // what the API addresses: Jira key, ServiceNow sys_id
	Key string `json:"key"` // what people see: Jira key, ServiceNow number
	URL string `json:"url"`
}

// Status is a ticket's state in the tracker.
type Status struct {
	Name     string
	Closed   bool
	ClosedAt time.Time // zero if unknown
}

type Provider interface {
	// Kind is "jira" or "servicenow".
	Kind() string
	// Test checks the URL, the credentials and the project or table.
	Test(ctx context.Context) error
	Create(ctx context.Context, issue Issue) (Ref, error)
	Status(ctx context.Context, id string) (Status, error)
	Comment(ctx context.Context, id, text string) error
	// Reopen moves a closed ticket back to an open state. Trackers often
	// forbid this for closed (not just resolved) tickets: callers fall back
	// to a comment.
	Reopen(ctx context.Context, id string) error
}

// RemoteError is an error answer from the tracker.
type RemoteError struct {
	Status int
	Body   string
}

func (e *RemoteError) Error() string {
	msg := fmt.Sprintf("tracker answered %d", e.Status)
	switch e.Status {
	case http.StatusUnauthorized:
		msg += " (check the user and token)"
	case http.StatusForbidden:
		msg += " (the account lacks permission)"
	case http.StatusNotFound:
		msg += " (check the URL, project or table)"
	}
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// IsNotFound reports whether err is a 404 from the tracker (ticket deleted).
func IsNotFound(err error) bool {
	var re *RemoteError
	return errors.As(err, &re) && re.Status == http.StatusNotFound
}

type client struct {
	base string
	http *http.Client
	auth func(*http.Request)
}

func newClient(base string, auth func(*http.Request), hc *http.Client) client {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return client{base: strings.TrimRight(base, "/"), http: hc, auth: auth}
}

// do sends a JSON request and decodes a JSON answer into out (if not nil).
func (c client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.auth(req)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode >= 300 {
		return &RemoteError{Status: res.StatusCode, Body: excerpt(raw)}
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("unexpected answer from the tracker: %w", err)
	}
	return nil
}

// excerpt keeps error bodies short and on one line for logs and the UI.
func excerpt(raw []byte) string {
	s := strings.Join(strings.Fields(string(raw)), " ")
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
