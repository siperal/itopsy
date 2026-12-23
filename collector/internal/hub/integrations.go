// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"

	"siperal.com/itopsy/collector/internal/hub/ticketing"
	"siperal.com/itopsy/collector/pkg/awscollect"
	"siperal.com/itopsy/collector/pkg/azurecollect"
	"siperal.com/itopsy/collector/pkg/gcpcollect"
)

// Integrations the hub talks to. Settings live in integrations.json;
// credentials in the encrypted secret box, write-only through the API.
var integrationSecrets = map[string][]string{
	"jira":       {"token"},
	"servicenow": {"password", "token"},
	"webhook":    {"url", "secret"},
	"report":     {},
	"entra":      {"secret"},
	"aws":        {"secretAccessKey"},
	"azure":      {"clientSecret"},
	"gcp":        {"serviceAccountKey"},
}

var accessKeyRe = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{12,124}$`)

var severities = []string{"Critical", "High", "Medium", "Low", "Negligible", "Unknown"}

// AutoRule creates tickets without anyone clicking: for every finding at
// least MinSeverity (and in Categories, if set) that has no ticket yet.
type AutoRule struct {
	Enabled     bool     `json:"enabled"`
	MinSeverity string   `json:"minSeverity"`
	Categories  []string `json:"categories,omitempty"`
	// MaxPerDay caps automatic tickets per tracker and UTC day.
	MaxPerDay int `json:"maxPerDay"`
}

func (r AutoRule) matches(f Finding) bool {
	if !r.Enabled || !atLeast(f.Severity, r.MinSeverity) {
		return false
	}
	return len(r.Categories) == 0 || slices.Contains(r.Categories, f.Category)
}

// atLeast reports whether severity sev is at least min.
func atLeast(sev, min string) bool {
	a, b := slices.Index(severities, sev), slices.Index(severities, min)
	return a >= 0 && b >= 0 && a <= b
}

type IntegrationConfig struct {
	ID      string `json:"id"` // jira | servicenow | webhook
	Enabled bool   `json:"enabled"`
	URL     string `json:"url,omitempty"` // jira, servicenow (the webhook URL is a secret)

	// Jira
	Deployment       string            `json:"deployment,omitempty"` // cloud | datacenter
	Email            string            `json:"email,omitempty"`
	Project          string            `json:"project,omitempty"`
	IssueType        string            `json:"issueType,omitempty"`
	Labels           []string          `json:"labels,omitempty"`
	Priorities       map[string]string `json:"priorities,omitempty"`
	ReopenTransition string            `json:"reopenTransition,omitempty"`

	// ServiceNow
	Username        string `json:"username,omitempty"`
	Table           string `json:"table,omitempty"`
	AssignmentGroup string `json:"assignmentGroup,omitempty"`
	Category        string `json:"category,omitempty"`
	ReopenState     string `json:"reopenState,omitempty"`

	// Trackers
	Auto        AutoRule `json:"auto"`
	SyncMinutes int      `json:"syncMinutes,omitempty"`

	// Webhook
	Format      string   `json:"format,omitempty"`      // generic | slack
	Events      []string `json:"events,omitempty"`      // new | resolved | verified | regressed
	MinSeverity string   `json:"minSeverity,omitempty"` // webhook, report

	// Report
	Recipients []string `json:"recipients,omitempty"`
	Frequency  string   `json:"frequency,omitempty"` // daily | weekly
	Weekday    int      `json:"weekday"`             // 0 = Sunday (weekly)
	Hour       int      `json:"hour"`                // 0-23, the hub's time zone

	// Entra ID connector (AzureHound on the hub)
	Tenant        string `json:"tenant,omitempty"`
	AppID         string `json:"appId,omitempty"`
	IntervalHours int    `json:"intervalHours,omitempty"` // connectors

	// AWS connector
	AccessKeyID           string `json:"accessKeyId,omitempty"`
	UseDefaultCredentials bool   `json:"useDefaultCredentials,omitempty"`
	RoleARN               string `json:"roleArn,omitempty"`
	ExternalID            string `json:"externalId,omitempty"`
	Regions               string `json:"regions,omitempty"` // comma-separated; empty = every enabled region

	// Azure connector (also Tenant, as the tenant id, and AppID)
	UseManagedIdentity bool   `json:"useManagedIdentity,omitempty"`
	Subscriptions      string `json:"subscriptions,omitempty"` // comma-separated ids; empty = every one visible

	// GCP connector
	UseMetadataServer bool   `json:"useMetadataServer,omitempty"`
	Projects          string `json:"projects,omitempty"` // comma-separated project ids; empty = every one visible

	Updated time.Time `json:"updated"`
}

// IntegrationView is a config as the API shows it: with which secrets are set.
type IntegrationView struct {
	IntegrationConfig
	Secrets map[string]bool `json:"secrets"`
}

var webhookEvents = []string{"new", "resolved", "verified", "regressed"}

func (c *IntegrationConfig) normalize() error {
	if _, ok := integrationSecrets[c.ID]; !ok {
		return fmt.Errorf("unknown integration %q", c.ID)
	}
	if c.URL != "" {
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("url must be an http(s) URL")
		}
	}
	if c.SyncMinutes == 0 {
		c.SyncMinutes = 10
	}
	if c.SyncMinutes < 2 || c.SyncMinutes > 24*60 {
		return errors.New("syncMinutes must be 2 to 1440")
	}
	if c.Auto.MinSeverity == "" {
		c.Auto.MinSeverity = "Critical"
	}
	if c.Auto.MaxPerDay == 0 {
		c.Auto.MaxPerDay = 20
	}
	if !slices.Contains(severities, c.Auto.MinSeverity) || c.Auto.MaxPerDay < 0 || c.Auto.MaxPerDay > 1000 {
		return errors.New("auto rule: invalid minimum severity or daily cap (0-1000)")
	}
	for sev := range c.Priorities {
		if !slices.Contains(severities, sev) {
			return fmt.Errorf("priorities: unknown severity %q", sev)
		}
	}
	if c.ID == "entra" || c.ID == "aws" || c.ID == "azure" || c.ID == "gcp" {
		if c.IntervalHours == 0 {
			c.IntervalHours = 24
		}
		if c.IntervalHours < 1 || c.IntervalHours > 24*7 {
			return errors.New("intervalHours must be 1 to 168")
		}
	}
	switch c.ID {
	case "gcp":
		if _, err := gcpcollect.ParseProjects(c.Projects); err != nil {
			return err
		}
	case "azure":
		if _, err := azurecollect.ParseSubscriptions(c.Subscriptions); err != nil {
			return err
		}
		if c.Tenant != "" && !azurecollect.ValidGUID(c.Tenant) {
			return errors.New("tenant must be the directory (tenant) id, a UUID")
		}
		if c.AppID != "" && !uuidRe.MatchString(c.AppID) {
			return errors.New("appId must be the application (client) id, a UUID")
		}
		if c.Enabled && !c.UseManagedIdentity && (c.Tenant == "" || c.AppID == "") {
			return errors.New("set the tenant id and the application (client) id, or use the hub's managed identity")
		}
	case "aws":
		if _, err := awscollect.ParseRegions(c.Regions); err != nil {
			return err
		}
		if c.RoleARN != "" && !awscollect.ValidRoleARN(c.RoleARN) {
			return errors.New("roleArn must be an IAM role ARN (arn:aws:iam::<account>:role/<name>)")
		}
		if c.AccessKeyID != "" && !accessKeyRe.MatchString(c.AccessKeyID) {
			return errors.New("accessKeyId must be an AWS access key id (AKIA…)")
		}
		if len(c.ExternalID) > 1224 {
			return errors.New("externalId too long")
		}
	case "entra":
		if c.Tenant != "" && !tenantRe.MatchString(c.Tenant) {
			return errors.New("tenant must be a domain such as contoso.onmicrosoft.com, or the tenant id")
		}
		if c.AppID != "" && !uuidRe.MatchString(c.AppID) {
			return errors.New("appId must be the application (client) id, a UUID")
		}
		if c.Enabled && (c.Tenant == "" || c.AppID == "") {
			return errors.New("set the tenant and the application (client) id")
		}
	case "jira":
		if c.Deployment != "cloud" && c.Deployment != "datacenter" {
			return errors.New(`deployment must be "cloud" or "datacenter"`)
		}
	case "report":
		rcpt, err := validRecipients(c.Recipients)
		if err != nil {
			return err
		}
		if len(rcpt) > 50 {
			return errors.New("at most 50 recipients")
		}
		if c.Enabled && len(rcpt) == 0 {
			return errors.New("add at least one recipient")
		}
		c.Recipients = rcpt
		if c.Frequency == "" {
			c.Frequency = "weekly"
		}
		if c.Frequency != "daily" && c.Frequency != "weekly" {
			return errors.New(`frequency must be "daily" or "weekly"`)
		}
		if c.Weekday < 0 || c.Weekday > 6 || c.Hour < 0 || c.Hour > 23 {
			return errors.New("weekday must be 0-6 and hour 0-23")
		}
		if c.MinSeverity == "" {
			c.MinSeverity = "High"
		}
		if !slices.Contains(severities, c.MinSeverity) {
			return errors.New("invalid minSeverity")
		}
	case "webhook":
		if c.Format == "" {
			c.Format = "generic"
		}
		if c.Format != "generic" && c.Format != "slack" {
			return errors.New(`format must be "generic" or "slack"`)
		}
		if len(c.Events) == 0 {
			c.Events = webhookEvents
		}
		for _, e := range c.Events {
			if !slices.Contains(webhookEvents, e) {
				return fmt.Errorf("unknown webhook event %q", e)
			}
		}
		if c.MinSeverity == "" {
			c.MinSeverity = "High"
		}
		if !slices.Contains(severities, c.MinSeverity) {
			return errors.New("invalid minSeverity")
		}
	}
	return nil
}

type integrationStore struct {
	mu   sync.Mutex
	path string
	cfg  map[string]IntegrationConfig
}

func openIntegrationStore(dataDir string) (*integrationStore, error) {
	s := &integrationStore{path: filepath.Join(dataDir, "integrations.json"), cfg: map[string]IntegrationConfig{}}
	raw, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.cfg); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	return s, nil
}

func (s *integrationStore) get(id string) (IntegrationConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cfg[id]
	return c, ok
}

func (s *integrationStore) all() []IntegrationConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []IntegrationConfig{}
	for _, id := range []string{"jira", "servicenow", "webhook", "report", "entra", "azure", "aws", "gcp"} {
		if c, ok := s.cfg[id]; ok {
			out = append(out, c)
		}
	}
	return out
}

func (s *integrationStore) put(c IntegrationConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg[c.ID] = c
	return s.saveLocked()
}

func (s *integrationStore) delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cfg, id)
	return s.saveLocked()
}

func (s *integrationStore) saveLocked() error {
	raw, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeState(s.path, raw)
}

// secret returns a stored credential, or "" if the hub has none.
func (s *Server) secret(id, field string) string {
	if s.secrets == nil {
		return ""
	}
	v, err := s.secrets.Get(id, field)
	if err != nil && !errors.Is(err, errNoSecret) {
		// Wrong key: integrations stay down, and the log says why.
		logOnce("secret:"+id, "cannot read integration credentials", "integration", id, "error", err)
	}
	return v
}

// provider builds the tracker client of an integration from its settings.
func (s *Server) provider(id string) (ticketing.Provider, error) {
	c, ok := s.integrations.get(id)
	if !ok {
		return nil, fmt.Errorf("%s is not configured", id)
	}
	switch id {
	case "jira":
		return ticketing.NewJira(ticketing.JiraConfig{
			URL: c.URL, Deployment: c.Deployment, Email: c.Email, Token: s.secret(id, "token"),
			Project: c.Project, IssueType: c.IssueType, Labels: c.Labels, Priorities: c.Priorities,
			ReopenTransition: c.ReopenTransition,
		}, nil)
	case "servicenow":
		return ticketing.NewServiceNow(ticketing.ServiceNowConfig{
			URL: c.URL, Username: c.Username, Password: s.secret(id, "password"), Token: s.secret(id, "token"),
			Table: c.Table, AssignmentGroup: c.AssignmentGroup, Category: c.Category, ReopenState: c.ReopenState,
		}, nil)
	}
	return nil, fmt.Errorf("%s is not a ticket tracker", id)
}

// ---------------------------------------------------------------------------
// HTTP (admin token)

func (s *Server) view(c IntegrationConfig) IntegrationView {
	set := map[string]bool{}
	for _, f := range integrationSecrets[c.ID] {
		set[f] = false
	}
	if s.secrets != nil {
		for f := range s.secrets.IsSet(c.ID) {
			set[f] = true
		}
	}
	return IntegrationView{IntegrationConfig: c, Secrets: set}
}

func (s *Server) listIntegrations(w http.ResponseWriter, r *http.Request) {
	out := []IntegrationView{}
	for _, c := range s.integrations.all() {
		out = append(out, s.view(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"integrations": out, "secretsAvailable": s.secrets != nil, "smtpConfigured": s.cfg.SMTP.configured()})
}

// putIntegration: body is an IntegrationConfig plus "secrets": {field: value}.
// A field left out keeps its value; an empty string removes it.
func (s *Server) putIntegration(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		IntegrationConfig
		Secrets map[string]string `json:"secrets"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	c := body.IntegrationConfig
	c.ID = id
	if err := c.normalize(); err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if len(body.Secrets) > 0 {
		if s.secrets == nil {
			httpError(w, http.StatusServiceUnavailable, errors.New("set ITOPSY_SECRETS_KEY on the hub to store credentials"))
			return
		}
		for f, v := range body.Secrets {
			if !slices.Contains(integrationSecrets[id], f) {
				httpError(w, http.StatusBadRequest, fmt.Errorf("unknown secret %q for %s", f, id))
				return
			}
			// A GCP service account key file holds a whole RSA private key.
			if limit := map[string]int{"serviceAccountKey": 16 << 10}[f]; len(v) > max(limit, 4096) {
				httpError(w, http.StatusBadRequest, fmt.Errorf("secret %q too long", f))
				return
			}
		}
		for f, v := range body.Secrets {
			if err := s.secrets.Set(id, f, v); err != nil {
				httpError(w, http.StatusInternalServerError, err)
				return
			}
		}
	}
	c.Updated = time.Now().UTC()
	if err := s.integrations.put(c); err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, s.view(c))
}

func (s *Server) deleteIntegration(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := integrationSecrets[id]; !ok {
		httpError(w, http.StatusNotFound, errors.New("unknown integration"))
		return
	}
	_ = s.integrations.delete(id)
	if s.secrets != nil {
		_ = s.secrets.Delete(id)
	}
	w.WriteHeader(http.StatusNoContent)
}

// testIntegration checks the connection; for a webhook it sends a test event.
func (s *Server) testIntegration(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var err error
	switch id {
	case "webhook":
		err = s.sendWebhook(ctx, webhookEvent{Event: "test", Message: "Itopsy webhook test"})
	case "report":
		err = s.sendReport(ctx, time.Now())
	case "entra", "aws", "azure", "gcp":
		// Checks the setup only; "Run now" (POST /connectors/{id}/run) collects.
		_, err = s.connectorReady(id)
	default:
		var p ticketing.Provider
		if p, err = s.provider(id); err == nil {
			err = p.Test(ctx)
		}
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
