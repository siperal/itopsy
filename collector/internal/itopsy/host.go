// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package itopsy

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"

	"siperal.com/itopsy/collector/pkg/host"
)

// CollectHost stores the identity of the device the agent runs on.
func CollectHost(ctx context.Context) error {
	slog.Debug("retrieving device/host info")
	h, err := host.HostInfo()
	if err != nil {
		return err
	}
	slog.Info("running on host", "id", h.ID, "os", h.Os, "platform", h.Platform)

	jsonData, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := os.WriteFile(HOST_JSON_FILE, jsonData, 0o600); err != nil {
		return err
	}
	slog.Info("host result saved", "filename", HOST_JSON_FILE)
	return nil
}
