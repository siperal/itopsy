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
	"strings"

	"siperal.com/itopsy/collector/internal/azurerm"
	"siperal.com/itopsy/collector/pkg/azurecollect"
)

// The Azure connector runs in the hub process (no external tool): it reads
// the subscriptions through the Resource Manager REST API and writes an
// Itopsy Azure snapshot into the job folder. Credentials: an app
// registration's client secret stored in the secret box, or the managed
// identity of the Azure VM the hub runs on (useManagedIdentity).

func (s *Server) azureReady(c IntegrationConfig) (collect, error) {
	subs, err := azurecollect.ParseSubscriptions(c.Subscriptions)
	if err != nil {
		return nil, err
	}
	o := azurecollect.Options{ManagedIdentity: c.UseManagedIdentity, Subscriptions: subs}
	if !c.UseManagedIdentity {
		if c.Tenant == "" || c.AppID == "" || s.secret("azure", "clientSecret") == "" {
			return nil, errors.New("set the tenant id, the application (client) id and the client secret, or use the hub's managed identity")
		}
		o.TenantID, o.ClientID, o.ClientSecret = c.Tenant, c.AppID, s.secret("azure", "clientSecret")
	}
	client, err := s.azureClient(o)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, dir string) error {
		slog.Info("azure connector starts", "tenant", c.Tenant, "subscriptions", len(subs), "managed_identity", c.UseManagedIdentity)
		snap, err := client.Collect(ctx)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			return err
		}
		out := filepath.Join(dir, azurerm.Folder, strings.ToLower(snap.TenantID)+".json")
		if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(out, raw, 0o640); err != nil {
			return fmt.Errorf("azure snapshot: %w", err)
		}
		return nil
	}, nil
}
