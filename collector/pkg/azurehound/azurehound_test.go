// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurehound

import (
	"slices"
	"strings"
	"testing"

	"siperal.com/itopsy/collector/pkg/config"
)

func TestArgs(t *testing.T) {
	var cfg config.Config
	if _, _, err := Args(cfg, "o.json"); err == nil {
		t.Fatal("no tenant: want an error")
	}
	cfg.Azurehound.Tenant, cfg.Azurehound.App = "corp.onmicrosoft.com", "app-id"
	if _, _, err := Args(cfg, "o.json"); err == nil {
		t.Fatal("no credential: want an error")
	}
	cfg.Azurehound.Secret = "s3cret"
	args, env, err := Args(cfg, "o.json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), "s3cret") {
		t.Errorf("secret on the command line: %v", args)
	}
	if !slices.Equal(env, []string{"AZUREHOUND_SECRET=s3cret"}) {
		t.Errorf("env = %v", env)
	}
	if want := "list az-ad -t corp.onmicrosoft.com -a app-id -o o.json"; strings.Join(args, " ") != want {
		t.Errorf("args = %v", args)
	}
}
