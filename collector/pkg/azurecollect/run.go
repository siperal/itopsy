// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurecollect

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"siperal.com/itopsy/collector/pkg/config"
)

// OutputDir is where the agent writes snapshots; the hub reads azurerm/*.json.
var OutputDir = filepath.Join("intel", "azurerm")

// Run collects the subscriptions the agent's identity reads (collect: azure):
// an app registration with a secret (azure.secret or ITOPSY_AZURE_SECRET),
// or the managed identity of the Azure VM the agent runs on.
func Run(ctx context.Context, cfg config.Config) error {
	slog.Info("azure resource collection starts")
	a := cfg.Azure
	subs, err := ParseSubscriptions(a.Subscriptions)
	if err != nil {
		return err
	}
	if !a.ManagedIdentity && (a.Tenant == "" || a.App == "" || a.Secret == "") {
		return errors.New("azure: set azure.tenant, azure.app and azure.secret (or ITOPSY_AZURE_SECRET), or azure.managedidentity")
	}
	c, err := NewClient(Options{TenantID: a.Tenant, ClientID: a.App, ClientSecret: a.Secret, ManagedIdentity: a.ManagedIdentity, Subscriptions: subs})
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
		slog.Warn("azure: could not read", "what", e)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(OutputDir, s.TenantID+".json"), raw, 0o600)
}
