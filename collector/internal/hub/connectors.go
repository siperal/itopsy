// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"siperal.com/itopsy/collector/internal/azure"
)

// Connectors the hub runs on a schedule. Each run collects into a job folder
// and queues it like an upload, so the worker stays the only graph writer.
// Agents can run the same collectors instead (collect: azurehound).

var (
	tenantRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	uuidRe   = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

type connectorState struct {
	LastRun   time.Time `json:"lastRun"`
	LastJob   string    `json:"lastJob,omitempty"`
	LastError string    `json:"lastError,omitempty"`
	Running   bool      `json:"running"`
}

type connectorStore struct {
	mu   sync.Mutex
	path string
	st   map[string]connectorState
}

func openConnectorStore(dataDir string) (*connectorStore, error) {
	s := &connectorStore{path: filepath.Join(dataDir, "connector-state.json"), st: map[string]connectorState{}}
	raw, err := os.ReadFile(s.path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &s.st); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, err
	}
	for id, st := range s.st {
		st.Running = false // a run the last restart interrupted
		s.st[id] = st
	}
	return s, nil
}

func (s *connectorStore) get(id string) connectorState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st[id]
}

// start marks a run as begun; false if one is already running.
func (s *connectorStore) start(id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st[id]
	if st.Running {
		return false
	}
	st.Running, st.LastRun = true, now.UTC()
	s.st[id] = st
	s.saveLocked()
	return true
}

func (s *connectorStore) finish(id, job string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.st[id]
	st.Running, st.LastJob, st.LastError = false, job, ""
	if err != nil {
		st.LastError = err.Error()
	}
	s.st[id] = st
	s.saveLocked()
}

func (s *connectorStore) saveLocked() {
	raw, err := json.MarshalIndent(s.st, "", "  ")
	if err == nil {
		err = writeState(s.path, raw)
	}
	if err != nil {
		slog.Warn("cannot save connector state", "error", err)
	}
}

// runner starts a collector. Tests replace it with a fake.
type runner func(ctx context.Context, program string, args, env []string) error

func execRunner(ctx context.Context, program string, args, env []string) error {
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = env
	var out tail
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(out.String()); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// tail keeps the last 2 KiB written to it, for error messages.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2048 {
		t.b = t.b[len(t.b)-2048:]
	}
	return len(p), nil
}
func (t *tail) String() string { return string(bytes.ToValidUTF8(t.b, nil)) }

// collectorEnv is the environment of a collector: not the hub's, which holds
// its own tokens and keys, only what network access needs.
func collectorEnv(home string, extra ...string) []string {
	env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "TZ"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return append(env, extra...)
}

// toolBinary finds a collector: the hub's tool store first, then PATH.
func (s *Server) toolBinary(name string) (string, error) {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	file := name
	if runtime.GOOS == "windows" {
		file += ".exe"
	}
	if f, ok := s.tools.file(name, platform, file); ok {
		return filepath.Join(s.tools.fileDir(name, platform), f.File), nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s is not installed on the hub: install it under Agents → Tools (platform %s)", name, platform)
}

// connectorIDs are the connectors the hub can run, in display order.
var connectorIDs = []string{"entra", "azure", "aws", "gcp"}

// collect fills dir with the files of one run (the job folder).
type collect func(ctx context.Context, dir string) error

// connectorReady checks what a run needs, without contacting the cloud,
// and returns the collection to run.
func (s *Server) connectorReady(id string) (collect, error) {
	c, ok := s.integrations.get(id)
	if !ok {
		return nil, fmt.Errorf("%s is not configured", id)
	}
	switch id {
	case "entra":
		return s.entraReady(c)
	case "aws":
		return s.awsReady(c)
	case "azure":
		return s.azureReady(c)
	case "gcp":
		return s.gcpReady(c)
	}
	return nil, fmt.Errorf("unknown connector %q", id)
}

func (s *Server) entraReady(c IntegrationConfig) (collect, error) {
	if c.Tenant == "" || c.AppID == "" {
		return nil, errors.New("set the tenant and the application (client) id")
	}
	if s.secret("entra", "secret") == "" {
		return nil, errors.New("no client secret stored")
	}
	bin, err := s.toolBinary("azurehound")
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, dir string) error {
		home, err := os.MkdirTemp(s.cfg.DataDir, "incoming-entra-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(home)
		out := filepath.Join(dir, azure.Folder, "azurehound.json")
		if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
			return err
		}
		// The secret goes through the environment: argv is visible to every local user.
		args := []string{"list", "az-ad", "-t", c.Tenant, "-a", c.AppID, "-o", out}
		env := collectorEnv(home, "AZUREHOUND_SECRET="+s.secret("entra", "secret"))
		slog.Info("entra connector starts", "tenant", c.Tenant)
		if err := s.run(ctx, bin, args, env); err != nil {
			return fmt.Errorf("azurehound: %w", err)
		}
		f, err := os.Open(out)
		if err != nil {
			return fmt.Errorf("azurehound wrote no export: %w", err)
		}
		defer f.Close()
		if err := azure.Check(f); err != nil {
			return fmt.Errorf("azurehound export: %w", err)
		}
		return nil
	}, nil
}

// startConnector begins a run in the background; false if one is running.
func (s *Server) startConnector(ctx context.Context, id string) (bool, error) {
	run, err := s.connectorReady(id)
	if err != nil {
		return false, err
	}
	if !s.connectors.start(id, time.Now()) {
		return false, nil
	}
	s.ticketWG.Add(1)
	go func() {
		defer s.ticketWG.Done()
		job, err := s.runConnectorJob(ctx, id, run)
		if err != nil {
			slog.Warn("connector failed", "connector", id, "error", err)
		}
		s.connectors.finish(id, job, err)
	}()
	return true, nil
}

func (s *Server) runConnectorJob(ctx context.Context, id string, run collect) (string, error) {
	j, err := s.newJob("connector", "", "hub", "")
	if err != nil {
		return "", err
	}
	j.Source = id
	rctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	if err := run(rctx, j.dir); err != nil {
		os.RemoveAll(j.dir)
		return "", err
	}
	j.Bytes = dirSize(j.dir)
	if !s.submit(j) {
		return "", errors.New("hub queue full")
	}
	return j.ID, nil
}

func dirSize(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// ConnectorLoop runs scheduled connectors until ctx ends.
func (s *Server) ConnectorLoop(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			for _, id := range connectorIDs {
				c, ok := s.integrations.get(id)
				if !ok || !c.Enabled {
					continue
				}
				st := s.connectors.get(id)
				if st.Running || now.Sub(st.LastRun) < time.Duration(c.IntervalHours)*time.Hour {
					continue
				}
				if _, err := s.startConnector(ctx, id); err != nil {
					logOnce("connector:"+id, "connector cannot run", "connector", id, "error", err)
					// Count the attempt, so a broken setup is not retried every minute.
					s.connectors.start(id, now)
					s.connectors.finish(id, "", err)
				}
			}
		}
	}
}

// ---------------------------------------------------------------------------
// HTTP (admin token)

func (s *Server) listConnectors(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	for _, id := range connectorIDs {
		st := s.connectors.get(id)
		v := map[string]any{"running": st.Running, "lastError": st.LastError, "lastJob": st.LastJob}
		if !st.LastRun.IsZero() {
			v["lastRun"] = st.LastRun
		}
		if c, ok := s.integrations.get(id); ok && c.Enabled {
			next := st.LastRun.Add(time.Duration(c.IntervalHours) * time.Hour)
			if next.Before(time.Now()) {
				next = time.Now()
			}
			v["next"] = next.UTC()
		}
		out[id] = v
	}
	writeJSON(w, http.StatusOK, map[string]any{"connectors": out})
}

func (s *Server) runConnector(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !slices.Contains(connectorIDs, id) {
		httpError(w, http.StatusNotFound, errors.New("unknown connector"))
		return
	}
	// Not the request context: the run outlives the request.
	started, err := s.startConnector(context.Background(), id)
	switch {
	case err != nil:
		httpError(w, http.StatusBadRequest, err)
	case !started:
		httpError(w, http.StatusConflict, errors.New("a run is already in progress"))
	default:
		writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
	}
}
