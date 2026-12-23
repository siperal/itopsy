// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package grype runs Anchore Grype against the SBOM produced by syft and
// stores the vulnerability report next to it.
package grype

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"siperal.com/itopsy/collector/pkg/term"
)

const (
	INPUT_SBOM = "intel/cyclonedx.json"
	OUTPUT     = "intel/grype.json"
)

// Run scans the CycloneDX SBOM. Syft must have run before.
func Run(ctx context.Context) error {
	program, err := term.Resolve("grype")
	if err != nil {
		return err
	}
	if _, err := os.Stat(INPUT_SBOM); err != nil {
		return fmt.Errorf("grype needs an SBOM at %s (run syft first): %w", INPUT_SBOM, err)
	}
	slog.Info("grype vulnerability scan starts", "sbom", INPUT_SBOM)
	return term.ExecuteQuiet(ctx, "grype", program, []string{
		"sbom:" + INPUT_SBOM, "-q", "-o", "json", "--file", OUTPUT,
	})
}
