// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package itopsy

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Run executes collection rounds: once, or every agent.interval until ctx ends.
func Run(ctx context.Context, errChan chan error) {
	if err := os.MkdirAll(INTEL_DIR, 0o700); err != nil {
		errChan <- err
		return
	}

	var interval time.Duration
	if cfg.Agent.Interval != "" {
		d, err := time.ParseDuration(cfg.Agent.Interval)
		if err != nil {
			errChan <- err
			return
		}
		interval = d
	}

	for {
		round(ctx, errChan)
		if interval == 0 {
			return
		}
		slog.Info("next collection round scheduled", "in", interval)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func round(ctx context.Context, errChan chan error) {
	// GraphDB connection (direct mode; agents normally upload to the hub)
	var driver neo4j.DriverWithContext
	if cfg.GraphDB.Active {
		slog.Info("connecting to graph db", "uri", cfg.GraphDB.Uri)
		d, err := neo4j.NewDriverWithContext(cfg.GraphDB.Uri, neo4j.BasicAuth(cfg.GraphDB.Username, cfg.GraphDB.Password, cfg.GraphDB.Realm))
		if err != nil {
			errChan <- err
			return
		}
		defer d.Close(ctx)
		if err := d.VerifyConnectivity(ctx); err != nil {
			errChan <- err
			return
		}
		driver = d
		slog.Info("connected to graph db")
	}

	if cfg.Collect != "!" {
		PrepareTools(ctx)
		Collect(ctx, errChan)
	} else {
		slog.Info("skipping data collection")
	}

	if cfg.Serialize != "!" {
		Serialize(ctx, driver, errChan)
	} else {
		slog.Info("skipping data serialization")
	}

	if cfg.Server.Url != "" {
		if err := Upload(ctx); err != nil {
			errChan <- err
		}
	}
}
