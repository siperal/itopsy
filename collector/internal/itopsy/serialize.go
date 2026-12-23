// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package itopsy

import (
	"context"
	"log/slog"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/ingest"
	"siperal.com/itopsy/collector/pkg/config"
)

// Serialize ingests the local intel folder: CQL files are always written,
// the graph DB is written too when a driver is given.
func Serialize(ctx context.Context, driver neo4j.DriverWithContext, errChan chan error) {
	slog.Info("serializing intel...")

	// "syft" is accepted as an alias for both SBOM formats.
	allow := func(source string) bool {
		if source == "correlate" {
			return cfg.Serialize != "!"
		}
		if source == "cyclonedx" || source == "spdx" {
			return config.Allowed(cfg.Serialize, source) || config.Allowed(cfg.Serialize, "syft")
		}
		return config.Allowed(cfg.Serialize, source)
	}
	sum, err := ingest.Dir(ctx, driver, INTEL_DIR, allow)
	if err != nil {
		errChan <- err
		return
	}
	for _, r := range sum.Results {
		slog.Info("serialized", "source", r.Source, "status", r.Status, "detail", r.Detail, "ms", r.DurationMs)
	}
	slog.Info("intel serialized", "device", sum.Device)
}
