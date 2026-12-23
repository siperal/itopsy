// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package azurehound runs SpecterOps AzureHound to collect Entra ID (Azure AD)
// objects and role assignments over Microsoft Graph.
package azurehound

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"siperal.com/itopsy/collector/pkg/config"
	"siperal.com/itopsy/collector/pkg/term"
)

// OutputFile is where the export goes; the hub reads azure/*.json.
var OutputFile = filepath.Join("intel", "azure", "azurehound.json")

// Run collects the tenant into OutputFile.
func Run(ctx context.Context, cfg config.Config) error {
	slog.Info("azurehound collection starts")
	program, err := term.Resolve("azurehound")
	if err != nil {
		return err
	}
	args, env, err := Args(cfg, OutputFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(OutputFile), 0o700); err != nil {
		return err
	}
	// A failed run must not leave last round's export to be uploaded again.
	_ = os.Remove(OutputFile)
	return term.ExecuteEnv(ctx, "azurehound", program, args, env)
}

// Args builds the command line and the environment. The client secret goes
// in AZUREHOUND_SECRET, never on the command line, where every local user
// could read it.
func Args(cfg config.Config, out string) (args, env []string, err error) {
	c := cfg.Azurehound
	if c.Tenant == "" || c.App == "" {
		return nil, nil, fmt.Errorf("azurehound: set azurehound.tenant and azurehound.app")
	}
	args = []string{"list", "az-ad", "-t", c.Tenant, "-a", c.App, "-o", out}
	switch {
	case c.Cert != "" && c.Key != "":
		args = append(args, "--cert", c.Cert, "-k", c.Key)
	case c.Secret != "":
		env = append(env, "AZUREHOUND_SECRET="+c.Secret)
	default:
		return nil, nil, fmt.Errorf("azurehound: set azurehound.secret (or ITOPSY_AZUREHOUND_SECRET), or azurehound.cert and azurehound.key")
	}
	if c.Proxy != "" {
		args = append(args, "--proxy", c.Proxy)
	}
	return args, env, nil
}
