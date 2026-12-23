// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Scheduled reports: a summary of the findings, what changed since the last
// report and the state of tickets, emailed daily or weekly. Settings are the
// "report" integration; SMTP comes from the hub's environment.

type reportState struct {
	LastSent     time.Time `json:"lastSent"`
	LastSnapshot string    `json:"lastSnapshot"`
	LastError    string    `json:"lastError,omitempty"`
}

type reportStore struct {
	mu   sync.Mutex
	path string
	st   reportState
}

func openReportStore(dataDir string) (*reportStore, error) {
	s := &reportStore{path: filepath.Join(dataDir, "report-state.json")}
	raw, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.st); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	return s, nil
}

func (s *reportStore) get() reportState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

func (s *reportStore) update(fn func(*reportState)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.st)
	if raw, err := json.MarshalIndent(s.st, "", "  "); err == nil {
		_ = writeState(s.path, raw)
	}
}

// lastOccurrence is the most recent scheduled time at or before now, in
// now's location (the hub's TZ).
func lastOccurrence(c IntegrationConfig, now time.Time) time.Time {
	occ := time.Date(now.Year(), now.Month(), now.Day(), c.Hour, 0, 0, 0, now.Location())
	if occ.After(now) {
		occ = occ.AddDate(0, 0, -1)
	}
	if c.Frequency == "weekly" {
		for int(occ.Weekday()) != c.Weekday {
			occ = occ.AddDate(0, 0, -1)
		}
	}
	return occ
}

// catchUp is how late a report may still go out, e.g. after a hub restart.
const catchUp = 2 * time.Hour

// reportDue reports whether a scheduled report should be sent now.
func reportDue(c IntegrationConfig, st reportState, now time.Time) bool {
	occ := lastOccurrence(c, now)
	return st.LastSent.Before(occ) && now.Sub(occ) < catchUp
}

// ---------------------------------------------------------------------------
// Content

type reportFinding struct {
	Severity, Title, Remediation string
	Affected                     int
}

type reportData struct {
	Title      string
	Date       string
	Since      string
	Total      int
	BySeverity []struct {
		Severity string
		Count    int
		Color    string
	}
	New         []reportFinding
	Resolved    []reportFinding
	MoreNew     int
	MoreRes     int
	Inventory   []InventoryChange
	Top         []reportFinding
	MinSeverity string
	Tickets     []struct {
		State string
		Count int
	}
	Regressed []Ticket
	URL       string
}

var sevColor = map[string]string{"Critical": "#b91c1c", "High": "#ea580c", "Medium": "#ca8a04", "Low": "#2563eb", "Negligible": "#6b7280", "Unknown": "#6b7280"}

func toReport(f Finding) reportFinding {
	r := reportFinding{Severity: f.Severity, Title: f.Title, Affected: len(f.Affected)}
	if len(f.Remediation) > 0 {
		r.Remediation = f.Remediation[0]
	}
	return r
}

// buildReport assembles the report. since is the snapshot of the previous
// report (nil: the first report, without changes).
func buildReport(cur, since *Snapshot, tickets []Ticket, minSeverity, publicURL string, now time.Time) reportData {
	d := reportData{
		Title:       "Itopsy security report",
		Date:        now.Format("2 January 2006 15:04 MST"),
		Total:       len(cur.Findings),
		MinSeverity: minSeverity,
	}
	if publicURL != "" {
		d.URL = strings.TrimRight(publicURL, "/")
	}
	counts := map[string]int{}
	for _, f := range cur.Findings {
		counts[f.Severity]++
	}
	for _, s := range severities {
		if counts[s] > 0 {
			d.BySeverity = append(d.BySeverity, struct {
				Severity string
				Count    int
				Color    string
			}{s, counts[s], sevColor[s]})
		}
	}
	bySev := func(list []Finding) []Finding {
		out := slices.Clone(list)
		slices.SortStableFunc(out, func(a, b Finding) int {
			return slices.Index(severities, a.Severity) - slices.Index(severities, b.Severity)
		})
		return out
	}
	if since != nil {
		d.Since = since.Taken.In(now.Location()).Format("2 January 2006 15:04")
		diff := DiffFindings(since.Findings, cur.Findings)
		for i, f := range bySev(diff.New) {
			if i == 20 {
				d.MoreNew = len(diff.New) - 20
				break
			}
			d.New = append(d.New, toReport(f))
		}
		for i, f := range bySev(diff.Resolved) {
			if i == 20 {
				d.MoreRes = len(diff.Resolved) - 20
				break
			}
			d.Resolved = append(d.Resolved, toReport(f))
		}
		d.Inventory = DiffCounts(since.Counts, cur.Counts)
		if len(d.Inventory) > 10 {
			d.Inventory = d.Inventory[:10]
		}
	}
	for _, f := range bySev(cur.Findings) {
		if len(d.Top) == 25 {
			break
		}
		if atLeast(f.Severity, minSeverity) {
			d.Top = append(d.Top, toReport(f))
		}
	}
	states := map[string]int{}
	for _, t := range tickets {
		states[t.State]++
		if t.State == "regressed" {
			d.Regressed = append(d.Regressed, t)
		}
	}
	for _, s := range []string{"open", "gone", "closed", "verified", "regressed"} {
		if states[s] > 0 {
			d.Tickets = append(d.Tickets, struct {
				State string
				Count int
			}{s, states[s]})
		}
	}
	return d
}

func (d reportData) Subject() string {
	parts := []string{}
	for _, s := range d.BySeverity {
		if s.Severity == "Critical" || s.Severity == "High" {
			parts = append(parts, fmt.Sprintf("%d %s", s.Count, strings.ToLower(s.Severity)))
		}
	}
	sub := fmt.Sprintf("Itopsy report: %d findings", d.Total)
	if len(parts) > 0 {
		sub += " (" + strings.Join(parts, ", ") + ")"
	}
	if len(d.New) > 0 {
		sub += fmt.Sprintf(", %d new", len(d.New)+d.MoreNew)
	}
	return sub
}

var stateNames = map[string]string{"open": "Open", "gone": "No longer detected", "closed": "Closed, awaiting verification", "verified": "Verified fixed", "regressed": "Regressed"}

var reportFuncs = template.FuncMap{
	"color": func(s string) string { return sevColor[s] },
	"state": func(s string) string { return stateNames[s] },
	"delta": func(c InventoryChange) string { return fmt.Sprintf("%+d", c.After-c.Before) },
}

var reportHTML = template.Must(template.New("report").Funcs(reportFuncs).Parse(`<!DOCTYPE html>
<html><body style="margin:0;padding:24px;background:#f4f5f7;font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1f2937">
<div style="max-width:720px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:24px">
<h1 style="margin:0 0 4px;font-size:20px">{{.Title}}</h1>
<p style="margin:0 0 16px;color:#6b7280;font-size:13px">{{.Date}}{{if .Since}} · changes since {{.Since}}{{end}}</p>
<p style="margin:0 0 8px;font-size:14px"><b>{{.Total}}</b> findings{{if .BySeverity}}:{{end}}
{{range .BySeverity}}<span style="display:inline-block;margin:2px 4px 2px 0;padding:2px 8px;border-radius:4px;background:{{.Color}};color:#fff;font-size:12px">{{.Count}} {{.Severity}}</span>{{end}}</p>
{{if .Since}}
<h2 style="font-size:16px;margin:20px 0 8px">What changed</h2>
{{if or .New .Resolved .Inventory}}
{{if .New}}<p style="margin:8px 0 4px;font-size:14px"><b>New findings</b></p><ul style="margin:0;padding-left:20px;font-size:13px">
{{range .New}}<li><span style="color:{{color .Severity}}">{{.Severity}}</span> · {{.Title}} ({{.Affected}} affected)</li>{{end}}
{{if .MoreNew}}<li>… {{.MoreNew}} more</li>{{end}}</ul>{{end}}
{{if .Resolved}}<p style="margin:8px 0 4px;font-size:14px"><b>Resolved</b></p><ul style="margin:0;padding-left:20px;font-size:13px">
{{range .Resolved}}<li>{{.Title}}</li>{{end}}{{if .MoreRes}}<li>… {{.MoreRes}} more</li>{{end}}</ul>{{end}}
{{if .Inventory}}<p style="margin:8px 0 4px;font-size:14px"><b>Inventory</b></p><table style="font-size:13px;border-collapse:collapse">
{{range .Inventory}}<tr><td style="padding:1px 12px 1px 0">{{.Label}}</td><td style="padding:1px 12px 1px 0;text-align:right">{{.Before}} → {{.After}}</td><td style="color:#6b7280">{{delta .}}</td></tr>{{end}}</table>{{end}}
{{else}}<p style="font-size:13px;color:#6b7280">No changes.</p>{{end}}
{{end}}
<h2 style="font-size:16px;margin:20px 0 8px">Top findings ({{.MinSeverity}} and above)</h2>
{{if .Top}}<table style="width:100%;font-size:13px;border-collapse:collapse">
{{range .Top}}<tr style="border-top:1px solid #f0f0f0"><td style="padding:6px 8px 6px 0;vertical-align:top;white-space:nowrap;color:{{color .Severity}}">{{.Severity}}</td>
<td style="padding:6px 0"><b>{{.Title}}</b> · {{.Affected}} affected{{if .Remediation}}<br><span style="color:#4b5563">{{.Remediation}}</span>{{end}}</td></tr>{{end}}
</table>{{else}}<p style="font-size:13px;color:#6b7280">None.</p>{{end}}
{{if .Tickets}}<h2 style="font-size:16px;margin:20px 0 8px">Tickets</h2><p style="font-size:13px;margin:0">
{{range $i, $t := .Tickets}}{{if $i}} · {{end}}{{state $t.State}}: <b>{{$t.Count}}</b>{{end}}</p>
{{if .Regressed}}<ul style="margin:6px 0 0;padding-left:20px;font-size:13px">{{range .Regressed}}<li><a href="{{.URL}}">{{.Key}}</a> regressed: {{.Title}}</li>{{end}}</ul>{{end}}{{end}}
{{if .URL}}<p style="margin:24px 0 0;font-size:13px"><a href="{{.URL}}/mitigations" style="color:#2563eb">Open Itopsy</a></p>{{end}}
<p style="margin:16px 0 0;font-size:11px;color:#9ca3af">Sent by Itopsy. Change the schedule or recipients under Integrations.</p>
</div></body></html>`))

func (d reportData) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n%d findings", d.Title, d.Date, d.Total)
	for _, s := range d.BySeverity {
		fmt.Fprintf(&b, " · %d %s", s.Count, s.Severity)
	}
	b.WriteString("\n")
	if d.Since != "" {
		fmt.Fprintf(&b, "\nWHAT CHANGED SINCE %s\n", d.Since)
		if len(d.New) == 0 && len(d.Resolved) == 0 && len(d.Inventory) == 0 {
			b.WriteString("No changes.\n")
		}
		for _, f := range d.New {
			fmt.Fprintf(&b, "+ [%s] %s (%d affected)\n", f.Severity, f.Title, f.Affected)
		}
		for _, f := range d.Resolved {
			fmt.Fprintf(&b, "- resolved: %s\n", f.Title)
		}
		for _, c := range d.Inventory {
			fmt.Fprintf(&b, "  %s: %d -> %d\n", c.Label, c.Before, c.After)
		}
	}
	fmt.Fprintf(&b, "\nTOP FINDINGS (%s AND ABOVE)\n", strings.ToUpper(d.MinSeverity))
	for _, f := range d.Top {
		fmt.Fprintf(&b, "[%s] %s (%d affected)\n", f.Severity, f.Title, f.Affected)
		if f.Remediation != "" {
			fmt.Fprintf(&b, "    %s\n", f.Remediation)
		}
	}
	if len(d.Tickets) > 0 {
		b.WriteString("\nTICKETS\n")
		for _, t := range d.Tickets {
			fmt.Fprintf(&b, "%s: %d\n", stateNames[t.State], t.Count)
		}
		for _, t := range d.Regressed {
			fmt.Fprintf(&b, "%s regressed: %s %s\n", t.Key, t.Title, t.URL)
		}
	}
	if d.URL != "" {
		fmt.Fprintf(&b, "\n%s/mitigations\n", d.URL)
	}
	return b.String()
}

func (d reportData) html() (string, error) {
	var buf bytes.Buffer
	err := reportHTML.Execute(&buf, d)
	return buf.String(), err
}

// currentReport builds the report for the latest snapshot.
func (s *Server) currentReport(now time.Time) (reportData, *Snapshot, error) {
	cur, err := s.snapshots.Get("latest")
	if err != nil {
		return reportData{}, nil, fmt.Errorf("no findings yet: the UI sends them after the first data collection")
	}
	c, _ := s.integrations.get("report")
	minSev := c.MinSeverity
	if minSev == "" {
		minSev = "High"
	}
	var since *Snapshot
	if id := s.reports.get().LastSnapshot; id != "" {
		since, _ = s.snapshots.Get(id)
	}
	if since == nil {
		since, _ = s.snapshots.Get("previous")
	}
	return buildReport(cur, since, s.tickets.list(), minSev, s.cfg.PublicURL, now), cur, nil
}

// sendReport emails the report now.
func (s *Server) sendReport(ctx context.Context, now time.Time) error {
	c, ok := s.integrations.get("report")
	if !ok || len(c.Recipients) == 0 {
		return fmt.Errorf("no recipients configured")
	}
	d, cur, err := s.currentReport(now)
	if err != nil {
		return err
	}
	html, err := d.html()
	if err != nil {
		return err
	}
	msg, err := message(s.cfg.SMTP.From, c.Recipients, d.Subject(), d.text(), html, now)
	if err != nil {
		return err
	}
	if err := sendMail(ctx, s.cfg.SMTP, c.Recipients, msg); err != nil {
		s.reports.update(func(st *reportState) { st.LastError = err.Error() })
		return err
	}
	s.reports.update(func(st *reportState) { st.LastSent, st.LastSnapshot, st.LastError = now.UTC(), cur.ID, "" })
	slog.Info("report sent", "recipients", len(c.Recipients), "findings", d.Total)
	return nil
}

// ReportLoop sends scheduled reports until ctx ends.
func (s *Server) ReportLoop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			c, ok := s.integrations.get("report")
			if !ok || !c.Enabled || !reportDue(c, s.reports.get(), now) {
				continue
			}
			sctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			if err := s.sendReport(sctx, now); err != nil {
				slog.Warn("scheduled report failed", "error", err)
				// Count the attempt as sent, so a broken mail server is not retried every minute.
				s.reports.update(func(st *reportState) { st.LastSent = now.UTC() })
			}
			cancel()
		}
	}
}

// previewReport: the report as HTML, without sending it.
func (s *Server) previewReport(w http.ResponseWriter, r *http.Request) {
	d, _, err := s.currentReport(time.Now())
	if err != nil {
		httpError(w, http.StatusNotFound, err)
		return
	}
	html, err := d.html()
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	_, _ = w.Write([]byte(html))
}

func (s *Server) reportStatus(w http.ResponseWriter, r *http.Request) {
	st := s.reports.get()
	out := map[string]any{"smtpConfigured": s.cfg.SMTP.configured(), "lastError": st.LastError}
	if !st.LastSent.IsZero() {
		out["lastSent"] = st.LastSent
	}
	if c, ok := s.integrations.get("report"); ok && c.Enabled {
		out["next"] = nextOccurrence(c, time.Now())
	}
	writeJSON(w, http.StatusOK, out)
}

// nextOccurrence is the first scheduled time after now.
func nextOccurrence(c IntegrationConfig, now time.Time) time.Time {
	step := 1
	if c.Frequency == "weekly" {
		step = 7
	}
	return lastOccurrence(c, now).AddDate(0, 0, step)
}
