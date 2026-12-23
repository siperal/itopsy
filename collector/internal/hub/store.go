// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"siperal.com/itopsy/collector/internal/ingest"
)

// Job is one ingestion request (agent upload or manual import).
type Job struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"` // agent | import
	Source   string          `json:"source,omitempty"`
	Device   string          `json:"device,omitempty"`
	Remote   string          `json:"remote,omitempty"`
	Version  string          `json:"agentVersion,omitempty"`
	Status   string          `json:"status"` // queued | running | done | failed
	Error    string          `json:"error,omitempty"`
	Bytes    int64           `json:"bytes"`
	Created  time.Time       `json:"created"`
	Finished *time.Time      `json:"finished,omitempty"`
	Summary  *ingest.Summary `json:"summary,omitempty"`
	dir      string
	tools    map[string]string
}

// Agent is what the hub knows about a device that uploads intel.
type Agent struct {
	Device     string    `json:"device"`
	Remote     string    `json:"remote"`
	Version    string    `json:"agentVersion"`
	FirstSeen  time.Time `json:"firstSeen"`
	LastSeen   time.Time `json:"lastSeen"`
	LastJob    string    `json:"lastJob"`
	LastStatus string    `json:"lastStatus"`
	Uploads    int       `json:"uploads"`
	// Tools maps tool name to the version the agent last reported.
	Tools map[string]string `json:"tools,omitempty"`
}

type state struct {
	Jobs   []*Job            `json:"jobs"`
	Agents map[string]*Agent `json:"agents"`
}

// store keeps hub bookkeeping in a JSON file: enough for an MVP, and the
// graph itself stays the single source of truth for security data.
type store struct {
	mu   sync.Mutex
	path string
	st   state
}

const maxJobs = 200

func openStore(dataDir string) (*store, error) {
	s := &store{path: filepath.Join(dataDir, "hub-state.json"), st: state{Agents: map[string]*Agent{}}}
	raw, err := os.ReadFile(s.path)
	if err == nil {
		if err := json.Unmarshal(raw, &s.st); err != nil {
			return nil, err
		}
		if s.st.Agents == nil {
			s.st.Agents = map[string]*Agent{}
		}
		// Jobs interrupted by a restart will never finish.
		for _, j := range s.st.Jobs {
			if j.Status == "queued" || j.Status == "running" {
				j.Status, j.Error = "failed", "interrupted by hub restart"
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *store) saveLocked() {
	raw, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return
	}
	if err := writeState(s.path, raw); err != nil {
		slog.Error("cannot save the hub state", "error", err)
	}
}

// writeState replaces a state file atomically.
func writeState(path string, raw []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *store) addJob(j *Job) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Jobs = append([]*Job{j}, s.st.Jobs...)
	if len(s.st.Jobs) > maxJobs {
		s.st.Jobs = s.st.Jobs[:maxJobs]
	}
	if j.Kind == "agent" && j.Device != "" {
		a, ok := s.st.Agents[j.Device]
		if !ok {
			a = &Agent{Device: j.Device, FirstSeen: j.Created}
			s.st.Agents[j.Device] = a
		}
		a.Remote, a.Version, a.LastSeen, a.LastJob, a.LastStatus = j.Remote, j.Version, j.Created, j.ID, j.Status
		a.Uploads++
		if len(j.tools) > 0 {
			a.Tools = j.tools
		}
	}
	s.saveLocked()
}

func (s *store) updateJob(j *Job, fn func(*Job)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(j)
	if a, ok := s.st.Agents[j.Device]; ok && a.LastJob == j.ID {
		a.LastStatus = j.Status
	}
	s.saveLocked()
}

// lastRound is when the last successful ingestion job finished.
func (s *store) lastRound() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last time.Time
	for _, j := range s.st.Jobs {
		if j.Status == "done" && j.Finished != nil && j.Finished.After(last) {
			last = *j.Finished
		}
	}
	return last
}

func (s *store) jobs() []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Job, 0, len(s.st.Jobs))
	for _, j := range s.st.Jobs {
		out = append(out, *j)
	}
	return out
}

func (s *store) agents() []Agent {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Agent, 0, len(s.st.Agents))
	for _, a := range s.st.Agents {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, k int) bool { return out[i].LastSeen.After(out[k].LastSeen) })
	return out
}
