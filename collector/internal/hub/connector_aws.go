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

	awsgraph "siperal.com/itopsy/collector/internal/aws"
	"siperal.com/itopsy/collector/pkg/awscollect"
)

// The AWS connector runs in the hub process (no external tool): it reads
// the account with the AWS SDK and writes an Itopsy AWS snapshot into the
// job folder. Credentials: an access key stored in the secret box, or the
// hub's own (environment, instance or task role) with useDefaultCredentials;
// either may assume a role in the target account.

func (s *Server) awsReady(c IntegrationConfig) (collect, error) {
	regions, err := awscollect.ParseRegions(c.Regions)
	if err != nil {
		return nil, err
	}
	o := awscollect.Options{RoleARN: c.RoleARN, ExternalID: c.ExternalID}
	if !c.UseDefaultCredentials {
		if c.AccessKeyID == "" || s.secret("aws", "secretAccessKey") == "" {
			return nil, errors.New("set the access key id and the secret access key, or use the hub's own credentials")
		}
		o.AccessKeyID, o.SecretAccessKey = c.AccessKeyID, s.secret("aws", "secretAccessKey")
	}
	return func(ctx context.Context, dir string) error {
		clients, err := s.awsClients(ctx, o)
		if err != nil {
			return err
		}
		slog.Info("aws connector starts", "role", c.RoleARN, "regions", len(regions))
		snap, err := awscollect.Collect(ctx, clients, regions)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			return err
		}
		out := filepath.Join(dir, awsgraph.Folder, snap.Account.ID+".json")
		if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(out, raw, 0o640); err != nil {
			return fmt.Errorf("aws snapshot: %w", err)
		}
		return nil
	}, nil
}
