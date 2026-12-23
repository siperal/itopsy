// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package buildinfo holds the version stamped at build time:
//
//	go build -ldflags "-X siperal.com/itopsy/collector/pkg/buildinfo.Version=v1.0.0"
package buildinfo

// Version of the collector and hub binaries ("dev" for local builds).
var Version = "dev"
