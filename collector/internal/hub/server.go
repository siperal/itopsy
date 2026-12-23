// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

// Package hub is the central Itopsy server. Agents POST their intel bundle
// here; the hub stores it, queues it and ingests it into the graph one job at
// a time (serial writes keep Memgraph free of write-write conflicts between
// overlapping network scans from different agents).
package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	awsgraph "siperal.com/itopsy/collector/internal/aws"
	"siperal.com/itopsy/collector/internal/azure"
	"siperal.com/itopsy/collector/internal/azurerm"
	gcpgraph "siperal.com/itopsy/collector/internal/gcp"
	"siperal.com/itopsy/collector/internal/ingest"
	"siperal.com/itopsy/collector/internal/opengraph"
	"siperal.com/itopsy/collector/internal/vex"
	"siperal.com/itopsy/collector/pkg/awscollect"
	"siperal.com/itopsy/collector/pkg/azurecollect"
	"siperal.com/itopsy/collector/pkg/gcpcollect"
	"siperal.com/itopsy/collector/pkg/tools"
)

type Config struct {
	Addr       string
	DataDir    string
	AgentToken string // agents: upload only
	AdminToken string // UI / operators: imports, job and agent listing
	MaxUpload  int64
	// Version is the hub build, sent as the User-Agent of tool downloads.
	Version string
	// SecretsKey encrypts integration credentials at rest (ITOPSY_SECRETS_KEY).
	SecretsKey string
	// SMTP sends scheduled reports (ITOPSY_SMTP_*).
	SMTP SMTPConfig
	// PublicURL of the UI, for links in reports (ITOPSY_PUBLIC_URL).
	PublicURL string
}

type Server struct {
	cfg     Config
	driver  neo4j.DriverWithContext
	store   *store
	tools   *toolStore
	fetcher *tools.Fetcher
	queue   chan *Job

	snapshots    *snapshotStore
	apiTokens    *tokenStore
	secrets      *secretBox
	integrations *integrationStore
	tickets      *ticketStore
	reports      *reportStore
	connectors   *connectorStore
	run          runner // starts connector collectors
	awsClients   func(context.Context, awscollect.Options) (awscollect.Clients, error)
	azureClient  func(azurecollect.Options) (*azurecollect.Client, error)
	gcpClient    func(gcpcollect.Options) (*gcpcollect.Client, error)
	ticketMu     sync.Mutex
	ticketWG     sync.WaitGroup // background ticketing runs
}

func New(cfg Config, driver neo4j.DriverWithContext) (*Server, error) {
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "uploads"), 0o750); err != nil {
		return nil, err
	}
	// Temporary directories of uploads a crash or restart interrupted.
	removeLeftovers(filepath.Join(cfg.DataDir, "incoming-*"))
	st, err := openStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	ts, err := openToolStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	snaps, err := openSnapshotStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	toks, err := openTokenStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	integ, err := openIntegrationStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	tks, err := openTicketStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	reps, err := openReportStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	conns, err := openConnectorStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	// Without a key, integrations that need credentials stay unavailable.
	var secrets *secretBox
	if cfg.SecretsKey != "" {
		if secrets, err = newSecretBox(cfg.SecretsKey, cfg.DataDir); err != nil {
			return nil, fmt.Errorf("secrets: %w", err)
		}
	}
	if cfg.MaxUpload == 0 {
		cfg.MaxUpload = 2 << 30
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	return &Server{
		cfg: cfg, driver: driver, store: st, tools: ts,
		fetcher:   tools.NewFetcher("itopsy-hub/" + cfg.Version),
		queue:     make(chan *Job, 256),
		snapshots: snaps, apiTokens: toks, secrets: secrets,
		integrations: integ, tickets: tks, reports: reps, connectors: conns, run: execRunner,
		awsClients:  awscollect.NewClients,
		azureClient: azurecollect.NewClient,
		gcpClient:   gcpcollect.NewClient,
	}, nil
}

// failedUploadTTL is how long uploads that could not be ingested are kept for
// troubleshooting. Ingested uploads are deleted at once: the graph has the data,
// and the files can hold credentials (linPEAS output).
const failedUploadTTL = 7 * 24 * time.Hour

// Worker ingests queued jobs until ctx is cancelled, and deletes old uploads.
func (s *Server) Worker(ctx context.Context) {
	s.removeOldUploads(time.Now())
	daily := time.NewTicker(24 * time.Hour)
	defer daily.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-daily.C:
			s.removeOldUploads(now)
		case j := <-s.queue:
			s.process(ctx, j)
		}
	}
}

func (s *Server) process(ctx context.Context, j *Job) {
	s.store.updateJob(j, func(j *Job) { j.Status = "running" })
	slog.Info("ingesting job", "job", j.ID, "device", j.Device, "kind", j.Kind)

	jctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	sum, err := ingest.Dir(jctx, s.driver, j.dir, nil)
	now := time.Now().UTC()
	s.store.updateJob(j, func(j *Job) {
		j.Finished = &now
		j.Summary = &sum
		switch {
		case err != nil:
			j.Status, j.Error = "failed", err.Error()
		case sum.Failed():
			j.Status, j.Error = "failed", "one or more sources failed"
		default:
			j.Status = "done"
		}
		if j.Device == "" {
			j.Device = sum.Device
		}
	})
	// Without a graph database nothing was stored: keep the files.
	if j.Status == "done" && s.driver != nil {
		if err := os.RemoveAll(j.dir); err != nil {
			slog.Warn("cannot delete ingested upload", "job", j.ID, "error", err)
		}
	}
	slog.Info("job finished", "job", j.ID, "status", j.Status, "error", j.Error)
}

// removeOldUploads deletes upload folders older than failedUploadTTL, except
// those of jobs that still wait in the queue.
func (s *Server) removeOldUploads(now time.Time) {
	if s.driver == nil {
		return
	}
	pending := map[string]bool{}
	for _, j := range s.store.jobs() {
		if j.Status == "queued" || j.Status == "running" {
			pending[j.ID] = true
		}
	}
	dirs, _ := filepath.Glob(filepath.Join(s.cfg.DataDir, "uploads", "*", "*"))
	for _, d := range dirs {
		info, err := os.Stat(d)
		if err != nil || pending[filepath.Base(d)] || now.Sub(info.ModTime()) < failedUploadTTL {
			continue
		}
		if err := os.RemoveAll(d); err != nil {
			slog.Warn("cannot delete old upload", "dir", d, "error", err)
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("POST /api/v1/ingest", s.auth(s.cfg.AgentToken, true, s.agentIngest))
	mux.HandleFunc("POST /api/v1/import", s.auth(s.cfg.AdminToken, false, s.manualImport))
	mux.HandleFunc("GET /api/v1/jobs", s.auth(s.cfg.AdminToken, false, s.listJobs))
	mux.HandleFunc("GET /api/v1/agents", s.auth(s.cfg.AdminToken, false, s.listAgents))

	// Third-party tools: managed from the UI, pulled by agents.
	mux.HandleFunc("GET /api/v1/tools", s.auth(s.cfg.AdminToken, false, s.listTools))
	mux.HandleFunc("POST /api/v1/tools/{name}/install", s.auth(s.cfg.AdminToken, false, s.installTool))
	mux.HandleFunc("POST /api/v1/tools/{name}/upload", s.auth(s.cfg.AdminToken, false, s.uploadTool))
	mux.HandleFunc("DELETE /api/v1/tools/{name}", s.auth(s.cfg.AdminToken, false, s.deleteTool))
	mux.HandleFunc("GET /api/v1/tools/manifest", s.auth(s.cfg.AgentToken, true, s.toolManifest))
	mux.HandleFunc("GET /api/v1/tools/files/{name}/{platform}/{file}", s.auth(s.cfg.AgentToken, true, s.toolFile))

	// Finding snapshots pushed by the UI: change tracking and fix verification.
	mux.HandleFunc("POST /api/v1/findings/snapshot", s.auth(s.cfg.AdminToken, false, s.postSnapshot))
	mux.HandleFunc("GET /api/v1/findings/snapshots", s.auth(s.cfg.AdminToken, false, s.listSnapshots))
	mux.HandleFunc("GET /api/v1/findings/diff", s.auth(s.cfg.AdminToken, false, s.findingsDiff))

	// API tokens for headless clients of the UI (MCP).
	mux.HandleFunc("GET /api/v1/tokens", s.auth(s.cfg.AdminToken, false, s.listTokens))
	mux.HandleFunc("POST /api/v1/tokens", s.auth(s.cfg.AdminToken, false, s.createToken))
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", s.auth(s.cfg.AdminToken, false, s.revokeToken))
	mux.HandleFunc("POST /api/v1/tokens/verify", s.auth(s.cfg.AdminToken, false, s.verifyToken))

	// Integrations (Jira, ServiceNow, webhook) and tickets.
	mux.HandleFunc("GET /api/v1/integrations", s.auth(s.cfg.AdminToken, false, s.listIntegrations))
	mux.HandleFunc("PUT /api/v1/integrations/{id}", s.auth(s.cfg.AdminToken, false, s.putIntegration))
	mux.HandleFunc("DELETE /api/v1/integrations/{id}", s.auth(s.cfg.AdminToken, false, s.deleteIntegration))
	mux.HandleFunc("POST /api/v1/integrations/{id}/test", s.auth(s.cfg.AdminToken, false, s.testIntegration))
	mux.HandleFunc("GET /api/v1/tickets", s.auth(s.cfg.AdminToken, false, s.listTickets))
	mux.HandleFunc("POST /api/v1/tickets", s.auth(s.cfg.AdminToken, false, s.postTicket))
	mux.HandleFunc("POST /api/v1/tickets/sync", s.auth(s.cfg.AdminToken, false, s.syncNow))

	// Scheduled reports (settings: the "report" integration).
	mux.HandleFunc("GET /api/v1/report/preview", s.auth(s.cfg.AdminToken, false, s.previewReport))
	mux.HandleFunc("GET /api/v1/report/status", s.auth(s.cfg.AdminToken, false, s.reportStatus))
	mux.HandleFunc("GET /api/v1/connectors", s.auth(s.cfg.AdminToken, false, s.listConnectors))
	mux.HandleFunc("POST /api/v1/connectors/{id}/run", s.auth(s.cfg.AdminToken, false, s.runConnector))
	return logRequests(mux)
}

// auth accepts the given token; agent endpoints also accept the admin token.
func (s *Server) auth(token string, alsoAdmin bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		ok := token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
		if !ok && alsoAdmin && s.cfg.AdminToken != "" {
			ok = subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.AdminToken)) == 1
		}
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing token"})
			return
		}
		next(w, r)
	}
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	status := map[string]any{"status": "ok", "graphdb": "disabled", "queued": len(s.queue)}
	if s.driver != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		if err := s.driver.VerifyConnectivity(ctx); err != nil {
			status["graphdb"], status["status"] = "unreachable: "+err.Error(), "degraded"
		} else {
			status["graphdb"] = "ok"
		}
	}
	writeJSON(w, http.StatusOK, status)
}

// agentTools parses the X-Itopsy-Tools header ("syft=v1.2.3 grype=v0.9.0").
func agentTools(h string) map[string]string {
	out := map[string]string{}
	for _, f := range strings.Fields(h) {
		k, v, ok := strings.Cut(f, "=")
		if ok && len(out) < 16 && len(k) <= 32 && len(v) <= 64 {
			out[k] = v
		}
	}
	return out
}

func (s *Server) newJob(kind, device, remote, version string) (*Job, error) {
	id := time.Now().UTC().Format("20060102T150405") + "-" + randHex(4)
	folder := safeName(device)
	if folder == "" {
		folder = "_import"
	}
	dir := filepath.Join(s.cfg.DataDir, "uploads", folder, id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Job{ID: id, Kind: kind, Device: device, Remote: remote, Version: version,
		Status: "queued", Created: time.Now().UTC(), dir: dir}, nil
}

func (s *Server) enqueue(w http.ResponseWriter, j *Job) {
	accepted := *j // the worker owns j as soon as it is queued
	if s.submit(j) {
		writeJSON(w, http.StatusAccepted, accepted)
		return
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "hub queue full, retry later"})
}

// submit records a job and queues it; false (job failed, files gone) when the queue is full.
func (s *Server) submit(j *Job) bool {
	s.store.addJob(j)
	select {
	case s.queue <- j:
		return true
	default:
		s.store.updateJob(j, func(j *Job) { j.Status, j.Error = "failed", "hub queue full" })
		os.RemoveAll(j.dir)
		return false
	}
}

// agentIngest: body is the tar.gz produced by the agent (itopsy.Bundle).
func (s *Server) agentIngest(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload)
	tmp, err := os.MkdirTemp(s.cfg.DataDir, "incoming-")
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	defer os.RemoveAll(tmp)

	cr := &countingReader{r: body}
	n, err := extractTarGz(cr, tmp)
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	h, err := ingest.LoadHost(tmp)
	if err != nil {
		httpError(w, http.StatusBadRequest, fmt.Errorf("bundle without valid host.json: %w", err))
		return
	}

	if len(h.ID) > maxDeviceID {
		httpError(w, http.StatusBadRequest, errors.New("device id too long"))
		return
	}
	version := r.Header.Get("X-Itopsy-Agent-Version")
	if len(version) > 64 {
		version = version[:64]
	}

	j, err := s.newJob("agent", h.ID, remoteIP(r), version)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	j.Bytes = cr.n
	j.tools = agentTools(r.Header.Get("X-Itopsy-Tools"))
	if err := os.Rename(tmp, j.dir); err != nil {
		// cross-device or existing dir: fall back to copying the extracted files
		if err := copyDir(tmp, j.dir); err != nil {
			os.RemoveAll(j.dir)
			httpError(w, http.StatusInternalServerError, err)
			return
		}
	}
	slog.Info("agent bundle received", "device", h.ID, "files", n, "bytes", cr.n, "remote", j.Remote)
	s.enqueue(w, j)
}

// manualImport: ?type=bundle|nmap|cyclonedx|spdx|grype|vex|ad|opengraph|azurehound|aws|azure|gcp&device=<id>, raw file as body.
func (s *Server) manualImport(w http.ResponseWriter, r *http.Request) {
	typ := r.URL.Query().Get("type")
	device := strings.TrimSpace(r.URL.Query().Get("device"))
	if len(device) > 128 {
		httpError(w, http.StatusBadRequest, errors.New("device id too long"))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxUpload))
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if len(raw) == 0 {
		httpError(w, http.StatusBadRequest, errors.New("empty upload"))
		return
	}

	j, err := s.newJob("import", device, remoteIP(r), "")
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	j.Source, j.Bytes = typ, int64(len(raw))

	trimmed := bytes.TrimLeft(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), " \t\r\n")
	switch typ {
	case "bundle":
		if _, err = extractTarGz(bytes.NewReader(raw), j.dir); err == nil {
			if h, herr := ingest.LoadHost(j.dir); herr == nil {
				j.Device = h.ID
			}
		}
	case "nmap":
		name := "nmap.json"
		if len(trimmed) > 0 && trimmed[0] == '<' {
			name = "nmap.xml"
		}
		err = os.WriteFile(filepath.Join(j.dir, name), raw, 0o640)
	case "cyclonedx", "spdx", "grype", "vex":
		if (typ == "cyclonedx" || typ == "spdx") && device == "" {
			err = errors.New("SBOM imports need a device name")
			break
		}
		if !json.Valid(raw) {
			err = errors.New("file is not valid JSON")
			break
		}
		if typ == "vex" {
			if _, perr := vex.Parse(raw); perr != nil {
				err = perr
				break
			}
		}
		err = os.WriteFile(filepath.Join(j.dir, typ+".json"), raw, 0o640)
	case "ad":
		if bytes.HasPrefix(raw, []byte("PK")) {
			_, err = extractADZip(raw, j.dir)
		} else if json.Valid(raw) {
			if err = os.MkdirAll(filepath.Join(j.dir, "ad"), 0o750); err == nil {
				err = os.WriteFile(filepath.Join(j.dir, "ad", "import.json"), raw, 0o640)
			}
		} else {
			err = errors.New("AD import must be a BloodHound/RustHound .zip or .json")
		}
	case "azurehound":
		if err = azure.Check(bytes.NewReader(raw)); err == nil {
			if err = os.MkdirAll(filepath.Join(j.dir, azure.Folder), 0o750); err == nil {
				err = os.WriteFile(filepath.Join(j.dir, azure.Folder, "azurehound.json"), raw, 0o640)
			}
		}
	case "aws":
		var snap *awsgraph.Snapshot
		if snap, err = awsgraph.Parse(bytes.NewReader(raw)); err == nil {
			if err = os.MkdirAll(filepath.Join(j.dir, awsgraph.Folder), 0o750); err == nil {
				err = os.WriteFile(filepath.Join(j.dir, awsgraph.Folder, snap.Account.ID+".json"), raw, 0o640)
			}
		}
	case "azure":
		var snap *azurerm.Snapshot
		if snap, err = azurerm.Parse(bytes.NewReader(raw)); err == nil {
			if err = os.MkdirAll(filepath.Join(j.dir, azurerm.Folder), 0o750); err == nil {
				err = os.WriteFile(filepath.Join(j.dir, azurerm.Folder, strings.ToLower(snap.TenantID)+".json"), raw, 0o640)
			}
		}
	case "gcp":
		var snap *gcpgraph.Snapshot
		if snap, err = gcpgraph.Parse(bytes.NewReader(raw)); err == nil {
			if err = os.MkdirAll(filepath.Join(j.dir, gcpgraph.Folder), 0o750); err == nil {
				err = os.WriteFile(filepath.Join(j.dir, gcpgraph.Folder, gcpcollect.FileName(snap.Identity)), raw, 0o640)
			}
		}
	case "opengraph":
		if bytes.HasPrefix(raw, []byte("PK")) {
			var n int
			if n, err = extractJSONZip(raw, filepath.Join(j.dir, opengraph.Folder), true); err == nil && n == 0 {
				err = errors.New("the zip holds no .json payload")
			}
			if err == nil {
				err = checkOpenGraphDir(filepath.Join(j.dir, opengraph.Folder))
			}
		} else if _, perr := opengraph.Parse(raw); perr != nil {
			err = perr
		} else if err = os.MkdirAll(filepath.Join(j.dir, opengraph.Folder), 0o750); err == nil {
			err = os.WriteFile(filepath.Join(j.dir, opengraph.Folder, "import.json"), raw, 0o640)
		}
	default:
		err = fmt.Errorf("unknown import type %q", typ)
	}
	if err == nil && device != "" && typ != "bundle" {
		hj, _ := json.Marshal(map[string]string{"id": device, "hostname": device})
		err = os.WriteFile(filepath.Join(j.dir, "host.json"), hj, 0o640)
	}
	if err != nil {
		os.RemoveAll(j.dir)
		httpError(w, http.StatusBadRequest, err)
		return
	}
	s.enqueue(w, j)
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.store.jobs()})
}

func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"agents": s.store.agents()})
}

// ---------------------------------------------------------------------------

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func safeName(s string) string {
	s = unsafeChars.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// maxDeviceID is the longest device id agents may report (a DNS name fits).
const maxDeviceID = 255

func removeLeftovers(pattern string) {
	dirs, _ := filepath.Glob(pattern)
	for _, d := range dirs {
		if err := os.RemoveAll(d); err != nil {
			slog.Warn("cannot remove leftover directory", "dir", d, "error", err)
		}
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// RandomToken returns a fresh 32-byte hex token.
func RandomToken() string { return randHex(32) }

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = writeLimited(target, in)
		return err
	})
}

func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if r.URL.Path != "/healthz" {
			slog.Info("http", "method", r.Method, "path", r.URL.Path, "remote", remoteIP(r), "ms", time.Since(start).Milliseconds())
		}
	})
}

// checkOpenGraphDir parses every extracted payload, so a bad file fails the
// upload instead of the ingestion job.
func checkOpenGraphDir(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if _, err := opengraph.Parse(raw); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
	}
	return nil
}
