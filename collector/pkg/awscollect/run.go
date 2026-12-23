// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package awscollect

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"siperal.com/itopsy/collector/pkg/config"
)

// OutputDir is where the agent writes snapshots; the hub reads aws/*.json.
var OutputDir = filepath.Join("intel", "aws")

// Run collects the account the agent's credentials reach (collect: aws).
func Run(ctx context.Context, cfg config.Config) error {
	slog.Info("aws collection starts")
	regions, err := ParseRegions(cfg.Aws.Regions)
	if err != nil {
		return err
	}
	clients, err := NewClients(ctx, Options{Profile: cfg.Aws.Profile, RoleARN: cfg.Aws.RoleARN, ExternalID: cfg.Aws.ExternalID})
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
	s, err := Collect(ctx, clients, regions)
	if err != nil {
		return err
	}
	for _, e := range s.Errors {
		slog.Warn("aws: could not read", "what", e)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	name := strings.ReplaceAll(s.Account.ID, "/", "_") + ".json"
	return os.WriteFile(filepath.Join(OutputDir, name), raw, 0o600)
}
