// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package itopsy

import (
	"log/slog"

	"siperal.com/itopsy/collector/pkg/buildinfo"
	"siperal.com/itopsy/collector/pkg/config"
)

const (
	INTEL_DIR      = "./intel"
	HOST_JSON_FILE = "./intel/host.json"
)

// Version is stamped at build time, see pkg/buildinfo.
var Version = buildinfo.Version

var cfg config.Config

func init() {
	slog.Debug("collector initialisation")
	cfg = config.LoadConfig()
}
