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
)

// Findings are computed by the UI (ui/lib/findings.ts). The UI pushes each
// result here as a snapshot, so the hub can track change over time, verify
// fixes and drive ticketing without anyone signed in.

// Finding is the part of a UI finding the hub needs.
type Finding struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Category string   `json:"category"`
	Layer    string   `json:"layer"`
	Summary  string   `json:"summary,omitempty"`
	Affected []string `json:"affected"`
	// Remediation steps, carried into tickets.
	Remediation []string `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`
	// Fingerprint is computed by the hub: id + sorted affected.
	Fingerprint string `json:"fingerprint"`
}

type Snapshot struct {
	ID    string    `json:"id"`
	Taken time.Time `json:"taken"`
	// Checked is the last time the UI sent these same findings again.
	Checked  time.Time `json:"checked"`
	Findings []Finding `json:"findings"`
	// Counts are the inventory counts per node label when the snapshot was taken.
	Counts map[string]int `json:"counts,omitempty"`
}

// SnapshotMeta lists a snapshot without its findings.
type SnapshotMeta struct {
	ID    string    `json:"id"`
	Taken time.Time `json:"taken"`
	Count int       `json:"count"`
}

type ChangedFinding struct {
	Before Finding `json:"before"`
	After  Finding `json:"after"`
}

type FindingsDiff struct {
	From      *SnapshotMeta     `json:"from"`
	To        *SnapshotMeta     `json:"to"`
	New       []Finding         `json:"new"`
	Resolved  []Finding         `json:"resolved"`
	Changed   []ChangedFinding  `json:"changed"`
	Unchanged int               `json:"unchanged"`
	Inventory []InventoryChange `json:"inventory"`
}

// InventoryChange is the count of one node label in both snapshots.
type InventoryChange struct {
	Label  string `json:"label"`
	Before int    `json:"before"`
	After  int    `json:"after"`
}

// DiffCounts lists every label whose count differs, largest change first.
func DiffCounts(before, after map[string]int) []InventoryChange {
	out := []InventoryChange{}
	seen := map[string]bool{}
	for _, m := range []map[string]int{after, before} {
		for l := range m {
			if seen[l] {
				continue
			}
			seen[l] = true
			if before[l] != after[l] {
				out = append(out, InventoryChange{Label: l, Before: before[l], After: after[l]})
			}
		}
	}
	abs := func(n int) int {
		if n < 0 {
			return -n
		}
		return n
	}
	sort.Slice(out, func(i, k int) bool {
		di, dk := abs(out[i].After-out[i].Before), abs(out[k].After-out[k].Before)
		if di != dk {
			return di > dk
		}
		return out[i].Label < out[k].Label
	})
	return out
}

const (
	maxSnapshots        = 100
	maxSnapshotFindings = 20000
)

// fingerprint identifies a finding together with what it affects, so that a
// finding whose affected list changes is "changed", not "unchanged".
func fingerprint(f Finding) string {
	aff := append([]string(nil), f.Affected...)
	sort.Strings(aff)
	h := sha256.Sum256([]byte(f.ID + "\x00" + strings.Join(aff, "\x00")))
	return hex.EncodeToString(h[:12])
}

// DiffFindings compares two finding lists by id.
func DiffFindings(before, after []Finding) FindingsDiff {
	d := FindingsDiff{New: []Finding{}, Resolved: []Finding{}, Changed: []ChangedFinding{}, Inventory: []InventoryChange{}}
	prev := make(map[string]Finding, len(before))
	for _, f := range before {
		prev[f.ID] = f
	}
	seen := make(map[string]bool, len(after))
	for _, f := range after {
		seen[f.ID] = true
		p, ok := prev[f.ID]
		switch {
		case !ok:
			d.New = append(d.New, f)
		case p.Fingerprint != f.Fingerprint || p.Severity != f.Severity:
			d.Changed = append(d.Changed, ChangedFinding{Before: p, After: f})
		default:
			d.Unchanged++
		}
	}
	for _, f := range before {
		if !seen[f.ID] {
			d.Resolved = append(d.Resolved, f)
		}
	}
	return d
}

// snapshotStore keeps the last maxSnapshots snapshots as files.
type snapshotStore struct {
	mu  sync.Mutex
	dir string
	// metas, oldest first.
	metas []SnapshotMeta
}

func openSnapshotStore(dataDir string) (*snapshotStore, error) {
	s := &snapshotStore{dir: filepath.Join(dataDir, "findings")}
	if err := os.MkdirAll(s.dir, 0o750); err != nil {
		return nil, err
	}
	files, _ := filepath.Glob(filepath.Join(s.dir, "*.json"))
	sort.Strings(files) // ids start with a sortable timestamp
	for _, f := range files {
		snap, err := readSnapshot(f)
		if err != nil {
			continue
		}
		s.metas = append(s.metas, SnapshotMeta{ID: snap.ID, Taken: snap.Taken, Count: len(snap.Findings)})
	}
	return s, nil
}

func readSnapshot(path string) (*Snapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snap Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func (s *snapshotStore) path(id string) string { return filepath.Join(s.dir, id+".json") }

// Add stores findings as a new snapshot, unless they equal the latest one.
// It returns the stored (or latest) snapshot and whether a new one was stored.
func (s *snapshotStore) Add(findings []Finding, counts map[string]int, now time.Time) (*Snapshot, bool, error) {
	for i := range findings {
		findings[i].Fingerprint = fingerprint(findings[i])
	}
	sort.Slice(findings, func(i, k int) bool { return findings[i].ID < findings[k].ID })

	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.metas); n > 0 {
		last, err := readSnapshot(s.path(s.metas[n-1].ID))
		if err == nil && sameFindings(last.Findings, findings) && sameCounts(last.Counts, counts) {
			last.Checked = now.UTC()
			if raw, err := json.Marshal(last); err == nil {
				_ = writeState(s.path(last.ID), raw)
			}
			return last, false, nil
		}
	}
	snap := &Snapshot{ID: now.UTC().Format("20060102T150405.000") + "-" + randHex(3), Taken: now.UTC(), Checked: now.UTC(), Findings: findings, Counts: counts}
	raw, err := json.Marshal(snap)
	if err != nil {
		return nil, false, err
	}
	if err := writeState(s.path(snap.ID), raw); err != nil {
		return nil, false, err
	}
	s.metas = append(s.metas, SnapshotMeta{ID: snap.ID, Taken: snap.Taken, Count: len(findings)})
	for len(s.metas) > maxSnapshots {
		_ = os.Remove(s.path(s.metas[0].ID))
		s.metas = s.metas[1:]
	}
	return snap, true, nil
}

func sameCounts(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func sameFindings(a, b []Finding) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a { // both sorted by id
		if a[i].ID != b[i].ID || a[i].Fingerprint != b[i].Fingerprint || a[i].Severity != b[i].Severity {
			return false
		}
	}
	return true
}

// List returns snapshot metadata, newest first.
func (s *snapshotStore) List() []SnapshotMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SnapshotMeta, len(s.metas))
	for i, m := range s.metas {
		out[len(s.metas)-1-i] = m
	}
	return out
}

// Get loads a snapshot by id; "" or "latest" is the newest, "previous" the one before.
func (s *snapshotStore) Get(id string) (*Snapshot, error) {
	s.mu.Lock()
	n := len(s.metas)
	switch id {
	case "", "latest":
		if n == 0 {
			s.mu.Unlock()
			return nil, os.ErrNotExist
		}
		id = s.metas[n-1].ID
	case "previous":
		if n < 2 {
			s.mu.Unlock()
			return nil, os.ErrNotExist
		}
		id = s.metas[n-2].ID
	}
	known := false
	for _, m := range s.metas {
		known = known || m.ID == id
	}
	s.mu.Unlock()
	if !known {
		return nil, os.ErrNotExist
	}
	return readSnapshot(s.path(id))
}

func metaOf(s *Snapshot) *SnapshotMeta {
	if s == nil {
		return nil
	}
	return &SnapshotMeta{ID: s.ID, Taken: s.Taken, Count: len(s.Findings)}
}

// ---------------------------------------------------------------------------
// HTTP

// postSnapshot: body {"findings": [...]} as computed by the UI.
func (s *Server) postSnapshot(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Findings []Finding      `json:"findings"`
		Counts   map[string]int `json:"counts"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20))
	if err := dec.Decode(&body); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if len(body.Counts) > 500 {
		httpError(w, http.StatusBadRequest, errors.New("too many count labels"))
		return
	}
	if len(body.Findings) > maxSnapshotFindings {
		httpError(w, http.StatusRequestEntityTooLarge, fmt.Errorf("more than %d findings", maxSnapshotFindings))
		return
	}
	for _, f := range body.Findings {
		if f.ID == "" || len(f.ID) > 512 {
			httpError(w, http.StatusBadRequest, errors.New("finding without a valid id"))
			return
		}
	}
	prev, _ := s.snapshots.Get("latest")
	snap, stored, err := s.snapshots.Add(body.Findings, body.Counts, time.Now())
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	s.onSnapshot(prev, snap, stored)
	writeJSON(w, http.StatusOK, map[string]any{"snapshot": metaOf(snap), "stored": stored})
}

func (s *Server) listSnapshots(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": s.snapshots.List()})
}

// findingsDiff: ?from=<id|previous>&to=<id|latest>, default previous → latest.
func (s *Server) findingsDiff(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to := q.Get("from"), q.Get("to")
	if from == "" {
		from = "previous"
	}
	toSnap, err := s.snapshots.Get(to)
	if err != nil {
		writeJSON(w, http.StatusOK, FindingsDiff{New: []Finding{}, Resolved: []Finding{}, Changed: []ChangedFinding{}, Inventory: []InventoryChange{}})
		return
	}
	var before []Finding
	var beforeCounts map[string]int
	fromSnap, err := s.snapshots.Get(from)
	if err == nil {
		before, beforeCounts = fromSnap.Findings, fromSnap.Counts
	}
	d := DiffFindings(before, toSnap.Findings)
	d.Inventory = DiffCounts(beforeCounts, toSnap.Counts)
	d.From, d.To = metaOf(fromSnap), metaOf(toSnap)
	writeJSON(w, http.StatusOK, d)
}

// onSnapshot runs after every push: webhooks for new and resolved findings
// (only when the findings changed), then ticketing in the background.
func (s *Server) onSnapshot(prev, cur *Snapshot, stored bool) {
	if stored {
		var before []Finding
		if prev != nil {
			before = prev.Findings
		}
		d := DiffFindings(before, cur.Findings)
		logSnapshot(cur, d)
		if prev != nil { // the first snapshot is the baseline, not news
			for i := range d.New {
				f := d.New[i]
				s.notify(webhookEvent{Event: "new", Finding: &f, Snapshot: cur.ID,
					Message: fmt.Sprintf("Itopsy: new %s finding: %s (%d affected)", f.Severity, f.Title, len(f.Affected))})
			}
			for i := range d.Resolved {
				f := d.Resolved[i]
				s.notify(webhookEvent{Event: "resolved", Finding: &f, Snapshot: cur.ID,
					Message: fmt.Sprintf("Itopsy: resolved: %s", f.Title)})
			}
		}
	}
	s.ticketWG.Add(1)
	go func() {
		defer s.ticketWG.Done()
		s.runTicketing(context.Background(), func(ctx context.Context) {
			if stored {
				s.autoCreate(ctx, cur)
			}
			s.applySteps(ctx, cur)
		})
	}()
}

func logSnapshot(cur *Snapshot, d FindingsDiff) {
	slog.Info("findings snapshot stored", "snapshot", cur.ID, "findings", len(cur.Findings),
		"new", len(d.New), "resolved", len(d.Resolved), "changed", len(d.Changed))
}
