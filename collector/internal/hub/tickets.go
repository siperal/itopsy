// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"siperal.com/itopsy/collector/internal/hub/ticketing"
)

// Ticket links a finding to a ticket in Jira or ServiceNow.
//
// States:
//
//	open       ticket open, finding still detected
//	gone       ticket open, finding no longer detected (a comment suggests closing it)
//	closed     ticket closed, waiting for a collection round to confirm the fix
//	verified   ticket closed and the finding is gone
//	regressed  the finding was still (or again) detected after the ticket was closed;
//	           Itopsy reopened the ticket, or commented if the tracker refused
type Ticket struct {
	ID          string        `json:"id"`
	Provider    string        `json:"provider"`
	FindingID   string        `json:"findingId"`
	Fingerprint string        `json:"fingerprint"`
	Title       string        `json:"title"`
	Severity    string        `json:"severity"`
	RemoteID    string        `json:"remoteId"`
	Key         string        `json:"key"`
	URL         string        `json:"url"`
	State       string        `json:"state"`
	RemoteState string        `json:"remoteState,omitempty"`
	Closed      bool          `json:"closed"`
	ClosedAt    *time.Time    `json:"closedAt,omitempty"`
	Auto        bool          `json:"auto"`
	CreatedBy   string        `json:"createdBy,omitempty"`
	Created     time.Time     `json:"created"`
	LastSync    *time.Time    `json:"lastSync,omitempty"`
	LastError   string        `json:"lastError,omitempty"`
	History     []TicketEvent `json:"history,omitempty"`
}

type TicketEvent struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

const maxTicketHistory = 20

func (t *Ticket) log(now time.Time, text string) {
	t.History = append(t.History, TicketEvent{Time: now.UTC(), Text: text})
	if len(t.History) > maxTicketHistory {
		t.History = t.History[len(t.History)-maxTicketHistory:]
	}
}

// step is what the tracker should be told after a state change.
type step struct {
	comment string
	reopen  bool
	event   string // webhook event, if any
}

// evaluate moves a ticket to its next state, given whether its finding is in
// the latest snapshot. lastRound is when the last ingestion job finished:
// a finding counts as "still there after the ticket was closed" only if a
// collection round ran after the close and the snapshot was taken after it.
func evaluate(t *Ticket, present bool, checked, lastRound time.Time) *step {
	if t.Closed {
		switch {
		case !present:
			if t.State != "verified" {
				t.State = "verified"
				return &step{comment: "Itopsy: verified fixed. The finding is no longer detected.", event: "verified"}
			}
		case t.ClosedAt != nil && lastRound.After(*t.ClosedAt) && !checked.Before(lastRound):
			if t.State != "regressed" {
				t.State = "regressed"
				return &step{comment: "Itopsy: the finding is detected again after this ticket was closed (data collected " +
					lastRound.UTC().Format("2006-01-02 15:04 MST") + "). Reopening.", reopen: true, event: "regressed"}
			}
		default:
			if t.State != "regressed" {
				t.State = "closed"
			}
		}
		return nil
	}
	if !present {
		if t.State != "gone" {
			t.State = "gone"
			return &step{comment: "Itopsy: the finding is no longer detected. Close this ticket once the fix is confirmed; Itopsy then marks it verified."}
		}
		return nil
	}
	if t.State == "gone" {
		t.State = "open"
		return &step{comment: "Itopsy: the finding is detected again."}
	}
	if t.State != "regressed" {
		t.State = "open"
	}
	return nil
}

// dedupeKey identifies a finding in the tracker (Jira label, ServiceNow correlation_id).
func dedupeKey(findingID string) string {
	h := sha256.Sum256([]byte(findingID))
	return "itopsy-" + hex.EncodeToString(h[:6])
}

func issueFor(f Finding) ticketing.Issue {
	is := ticketing.Issue{
		Summary:   "[Itopsy] " + f.Title,
		Severity:  f.Severity,
		Labels:    []string{"itopsy"},
		DedupeKey: dedupeKey(f.ID),
	}
	if f.Summary != "" {
		is.Sections = append(is.Sections, ticketing.Section{Lines: []string{f.Summary}})
	}
	is.Sections = append(is.Sections, ticketing.Section{Lines: []string{fmt.Sprintf("Severity: %s · Category: %s", f.Severity, f.Category)}})
	aff := ticketing.Section{Title: fmt.Sprintf("Affected (%d)", len(f.Affected))}
	for i, a := range f.Affected {
		if i == 50 {
			aff.Lines = append(aff.Lines, fmt.Sprintf("- … %d more (see Itopsy)", len(f.Affected)-50))
			break
		}
		aff.Lines = append(aff.Lines, "- "+a)
	}
	is.Sections = append(is.Sections, aff)
	if len(f.Remediation) > 0 {
		rem := ticketing.Section{Title: "Remediation"}
		for _, r := range f.Remediation {
			rem.Lines = append(rem.Lines, "- "+r)
		}
		is.Sections = append(is.Sections, rem)
	}
	if len(f.References) > 0 {
		ref := ticketing.Section{Title: "References"}
		for i, r := range f.References {
			if i == 10 {
				break
			}
			ref.Lines = append(ref.Lines, "- "+r)
		}
		is.Sections = append(is.Sections, ref)
	}
	is.Sections = append(is.Sections, ticketing.Section{Lines: []string{
		"Created by Itopsy (finding " + f.ID + "). Itopsy follows this ticket: when it is closed, the next data collection verifies the fix.",
	}})
	return is
}

// ---------------------------------------------------------------------------
// Store

type ticketStore struct {
	mu      sync.Mutex
	path    string
	tickets []*Ticket
}

func openTicketStore(dataDir string) (*ticketStore, error) {
	s := &ticketStore{path: filepath.Join(dataDir, "tickets.json")}
	raw, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.tickets); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	return s, nil
}

func (s *ticketStore) saveLocked() {
	raw, err := json.MarshalIndent(s.tickets, "", "  ")
	if err == nil {
		err = writeState(s.path, raw)
	}
	if err != nil {
		slog.Error("cannot save tickets", "error", err)
	}
}

func (s *ticketStore) list() []Ticket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Ticket, 0, len(s.tickets))
	for _, t := range s.tickets {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Created.After(out[k].Created) })
	return out
}

func (s *ticketStore) find(provider, findingID string) *Ticket {
	for _, t := range s.tickets {
		if t.Provider == provider && t.FindingID == findingID {
			return t
		}
	}
	return nil
}

func (s *ticketStore) autoToday(provider string, now time.Time) int {
	day := now.UTC().Format("2006-01-02")
	n := 0
	for _, t := range s.tickets {
		if t.Provider == provider && t.Auto && t.Created.UTC().Format("2006-01-02") == day {
			n++
		}
	}
	return n
}

// ---------------------------------------------------------------------------
// Engine. ticketMu serialises everything that talks to trackers, so a sync,
// a snapshot and a manual create never race on the same ticket.

var ticketTrackers = []string{"jira", "servicenow"}

func (s *Server) trackerEnabled(id string) (IntegrationConfig, bool) {
	c, ok := s.integrations.get(id)
	return c, ok && c.Enabled
}

var errTicketExists = errors.New("this finding already has a ticket in that tracker")

// createTicket opens a ticket for f in the given tracker.
func (s *Server) createTicket(ctx context.Context, provider string, f Finding, auto bool, by string) (*Ticket, error) {
	if _, ok := s.trackerEnabled(provider); !ok {
		return nil, fmt.Errorf("%s is not enabled", provider)
	}
	s.tickets.mu.Lock()
	existing := s.tickets.find(provider, f.ID)
	s.tickets.mu.Unlock()
	if existing != nil {
		return existing, errTicketExists
	}
	p, err := s.provider(provider)
	if err != nil {
		return nil, err
	}
	ref, err := p.Create(ctx, issueFor(f))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	t := &Ticket{
		ID: randHex(8), Provider: provider, FindingID: f.ID, Fingerprint: f.Fingerprint,
		Title: f.Title, Severity: f.Severity, RemoteID: ref.ID, Key: ref.Key, URL: ref.URL,
		State: "open", Auto: auto, CreatedBy: by, Created: now,
	}
	how := "by " + by
	if auto {
		how = "automatically"
	}
	t.log(now, "created "+how)
	s.tickets.mu.Lock()
	s.tickets.tickets = append(s.tickets.tickets, t)
	s.tickets.saveLocked()
	s.tickets.mu.Unlock()
	slog.Info("ticket created", "provider", provider, "key", ref.Key, "finding", f.ID, "auto", auto)
	return t, nil
}

// applySteps evaluates every ticket against snap and tells the trackers.
func (s *Server) applySteps(ctx context.Context, snap *Snapshot) {
	if snap == nil {
		return
	}
	present := make(map[string]bool, len(snap.Findings))
	for _, f := range snap.Findings {
		present[f.ID] = true
	}
	lastRound := s.store.lastRound()
	checked := snap.Checked
	if checked.IsZero() {
		checked = snap.Taken
	}

	s.tickets.mu.Lock()
	type todo struct {
		t    *Ticket
		step *step
	}
	var work []todo
	for _, t := range s.tickets.tickets {
		if st := evaluate(t, present[t.FindingID], checked, lastRound); st != nil {
			work = append(work, todo{t, st})
			t.log(time.Now(), "state "+t.State)
		}
	}
	s.tickets.saveLocked()
	s.tickets.mu.Unlock()

	for _, w := range work {
		if _, ok := s.trackerEnabled(w.t.Provider); !ok {
			continue
		}
		p, err := s.provider(w.t.Provider)
		if err != nil {
			continue
		}
		text := w.step.comment
		reopened := false
		if w.step.reopen {
			if err := p.Reopen(ctx, w.t.RemoteID); err != nil {
				text += " Itopsy could not reopen it (" + err.Error() + "): please reopen it."
			} else {
				reopened = true
			}
		}
		cerr := p.Comment(ctx, w.t.RemoteID, text)
		s.tickets.mu.Lock()
		if reopened {
			w.t.Closed, w.t.ClosedAt = false, nil
		}
		w.t.LastError = ""
		if cerr != nil {
			w.t.LastError = "comment: " + cerr.Error()
		}
		copyT := *w.t
		s.tickets.saveLocked()
		s.tickets.mu.Unlock()
		if w.step.event != "" {
			f := findingByID(snap, w.t.FindingID)
			s.notify(webhookEvent{Event: w.step.event, Ticket: &copyT, Finding: f,
				Message: fmt.Sprintf("Itopsy: %s %s (%s): %s", copyT.Key, w.step.event, copyT.Severity, copyT.Title)})
		}
	}
}

func findingByID(snap *Snapshot, id string) *Finding {
	for i := range snap.Findings {
		if snap.Findings[i].ID == id {
			f := snap.Findings[i]
			return &f
		}
	}
	return nil
}

// autoCreate opens tickets for findings the auto rules match.
func (s *Server) autoCreate(ctx context.Context, snap *Snapshot) {
	if snap == nil {
		return
	}
	for _, id := range ticketTrackers {
		c, ok := s.trackerEnabled(id)
		if !ok || !c.Auto.Enabled {
			continue
		}
		// Most severe first, so the daily cap keeps the important ones.
		cands := []Finding{}
		for _, f := range snap.Findings {
			if c.Auto.matches(f) {
				cands = append(cands, f)
			}
		}
		sort.SliceStable(cands, func(i, k int) bool {
			return atLeast(cands[i].Severity, cands[k].Severity) && cands[i].Severity != cands[k].Severity
		})
		for _, f := range cands {
			s.tickets.mu.Lock()
			exists := s.tickets.find(id, f.ID) != nil
			full := s.tickets.autoToday(id, time.Now()) >= c.Auto.MaxPerDay
			s.tickets.mu.Unlock()
			if full {
				logOnce("autocap:"+id+time.Now().UTC().Format("2006-01-02"), "daily cap of automatic tickets reached", "provider", id)
				break
			}
			if exists {
				continue
			}
			if _, err := s.createTicket(ctx, id, f, true, "itopsy"); err != nil {
				slog.Warn("automatic ticket failed", "provider", id, "finding", f.ID, "error", err)
				break // tracker down or misconfigured: try again with the next snapshot
			}
		}
	}
}

// syncTickets pulls the status of every ticket of a tracker.
func (s *Server) syncTickets(ctx context.Context, provider string) error {
	p, err := s.provider(provider)
	if err != nil {
		return err
	}
	s.tickets.mu.Lock()
	var mine []*Ticket
	for _, t := range s.tickets.tickets {
		if t.Provider == provider && t.State != "verified" {
			mine = append(mine, t)
		}
	}
	s.tickets.mu.Unlock()

	for _, t := range mine {
		st, err := p.Status(ctx, t.RemoteID)
		now := time.Now().UTC()
		s.tickets.mu.Lock()
		t.LastSync = &now
		switch {
		case ticketing.IsNotFound(err):
			t.LastError = "ticket not found in the tracker (deleted?)"
		case err != nil:
			t.LastError = err.Error()
		default:
			t.LastError = ""
			t.RemoteState = st.Name
			if st.Closed && !t.Closed {
				closed := st.ClosedAt
				if closed.IsZero() {
					closed = now
				}
				t.Closed, t.ClosedAt = true, &closed
				t.log(now, "closed in "+provider+" ("+st.Name+")")
			} else if !st.Closed && t.Closed {
				t.Closed, t.ClosedAt = false, nil
				t.log(now, "reopened in "+provider)
			}
		}
		s.tickets.mu.Unlock()
		if err != nil && ctx.Err() != nil {
			break
		}
	}
	s.tickets.mu.Lock()
	s.tickets.saveLocked()
	s.tickets.mu.Unlock()
	return nil
}

// TicketLoop syncs trackers on their schedule until ctx ends.
func (s *Server) TicketLoop(ctx context.Context) {
	last := map[string]time.Time{}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			for _, id := range ticketTrackers {
				c, ok := s.trackerEnabled(id)
				if !ok || now.Sub(last[id]) < time.Duration(c.SyncMinutes)*time.Minute {
					continue
				}
				last[id] = now
				s.runTicketing(ctx, func(ctx context.Context) {
					if err := s.syncTickets(ctx, id); err != nil {
						logOnce("sync:"+id+err.Error(), "ticket sync failed", "provider", id, "error", err)
					}
					latest, _ := s.snapshots.Get("latest")
					s.applySteps(ctx, latest)
				})
			}
		}
	}
}

// runTicketing runs fn alone, with a time limit.
func (s *Server) runTicketing(ctx context.Context, fn func(context.Context)) {
	s.ticketMu.Lock()
	defer s.ticketMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	fn(ctx)
}

// ---------------------------------------------------------------------------
// HTTP (admin token; the UI decides who may create tickets)

func (s *Server) listTickets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"tickets": s.tickets.list()})
}

// postTicket: body {"findingId", "provider", "createdBy"}. The finding is
// taken from the latest snapshot, so tickets show what the hub verifies.
func (s *Server) postTicket(w http.ResponseWriter, r *http.Request) {
	var body struct {
		FindingID string `json:"findingId"`
		Provider  string `json:"provider"`
		CreatedBy string `json:"createdBy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	snap, err := s.snapshots.Get("latest")
	var f *Finding
	if err == nil {
		f = findingByID(snap, body.FindingID)
	}
	if f == nil {
		httpError(w, http.StatusNotFound, errors.New("finding not in the latest snapshot; refresh and try again"))
		return
	}
	by := strings.TrimSpace(body.CreatedBy)
	if by == "" || len(by) > 128 {
		by = "admin"
	}
	var t *Ticket
	s.runTicketing(r.Context(), func(ctx context.Context) {
		t, err = s.createTicket(ctx, body.Provider, *f, false, by)
	})
	switch {
	case errors.Is(err, errTicketExists):
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "ticket": t})
	case err != nil:
		httpError(w, http.StatusBadGateway, err)
	default:
		writeJSON(w, http.StatusCreated, t)
	}
}

// syncNow syncs every enabled tracker and re-verifies, at once.
func (s *Server) syncNow(w http.ResponseWriter, r *http.Request) {
	errs := map[string]string{}
	s.runTicketing(r.Context(), func(ctx context.Context) {
		for _, id := range ticketTrackers {
			if _, ok := s.trackerEnabled(id); !ok {
				continue
			}
			if err := s.syncTickets(ctx, id); err != nil {
				errs[id] = err.Error()
			}
		}
		latest, _ := s.snapshots.Get("latest")
		s.applySteps(ctx, latest)
	})
	writeJSON(w, http.StatusOK, map[string]any{"tickets": s.tickets.list(), "errors": errs})
}
