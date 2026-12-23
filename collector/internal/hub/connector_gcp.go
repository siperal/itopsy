// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	gcpgraph "siperal.com/itopsy/collector/internal/gcp"
	"siperal.com/itopsy/collector/pkg/gcpcollect"
)

// The GCP connector runs in the hub process (no external tool): it reads
// the projects through the Google Cloud REST APIs and writes an Itopsy GCP
// snapshot into the job folder. Credentials: a service account JSON key
// stored in the secret box, or the service account of the GCE VM the hub
// runs on (useMetadataServer).

func (s *Server) gcpReady(c IntegrationConfig) (collect, error) {
	projects, err := gcpcollect.ParseProjects(c.Projects)
	if err != nil {
		return nil, err
	}
	o := gcpcollect.Options{UseMetadata: c.UseMetadataServer, Projects: projects}
	if !c.UseMetadataServer {
		key := s.secret("gcp", "serviceAccountKey")
		if key == "" {
			return nil, errors.New("paste a service account JSON key, or use the hub's own service account (metadata server)")
		}
		o.ServiceAccountKey = []byte(key)
	}
	client, err := s.gcpClient(o)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, dir string) error {
		slog.Info("gcp connector starts", "projects", len(projects), "metadata", c.UseMetadataServer)
		snap, err := client.Collect(ctx)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			return err
		}
		out := filepath.Join(dir, gcpgraph.Folder, gcpcollect.FileName(snap.Identity))
		if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(out, raw, 0o640); err != nil {
			return fmt.Errorf("gcp snapshot: %w", err)
		}
		return nil
	}, nil
}
