// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package gcpcollect

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"siperal.com/itopsy/collector/pkg/config"
)

// OutputDir is where the agent writes snapshots; the hub reads gcp/*.json.
var OutputDir = filepath.Join("intel", "gcp")

// Run collects the projects the agent's identity reads (collect: gcp): a
// service account key file (gcp.keyfile, or GOOGLE_APPLICATION_CREDENTIALS),
// or the service account of the GCE VM the agent runs on (gcp.metadata).
func Run(ctx context.Context, cfg config.Config) error {
	slog.Info("gcp collection starts")
	g := cfg.Gcp
	projects, err := ParseProjects(g.Projects)
	if err != nil {
		return err
	}
	o := Options{UseMetadata: g.Metadata, Projects: projects}
	if !g.Metadata {
		path := g.KeyFile
		if path == "" {
			path = os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")
		}
		if path == "" {
			return errors.New("gcp: set gcp.keyfile (a service account key) or gcp.metadata")
		}
		if o.ServiceAccountKey, err = os.ReadFile(path); err != nil {
			return err
		}
	}
	c, err := NewClient(o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(OutputDir, 0o700); err != nil {
		return err
	}
	// Last round's snapshots must not be uploaded again.
	old, _ := filepath.Glob(filepath.Join(OutputDir, "*.json"))
	for _, f := range old {
		_ = os.Remove(f)
	}
	s, err := c.Collect(ctx)
	if err != nil {
		return err
	}
	for _, e := range s.Errors {
		slog.Warn("gcp: could not read", "what", e)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(OutputDir, FileName(s.Identity)), raw, 0o600)
}

// FileName names a snapshot after the identity that collected it.
func FileName(identity string) string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_' {
			return r
		}
		return '_'
	}, strings.ToLower(identity))
	if name == "" {
		name = "gcp"
	}
	return name + ".json"
}
