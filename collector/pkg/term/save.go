// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package term

import (
	"log/slog"
	"os"
)

func save(id, logs string) error {
	filename := "intel/" + id + ".log"

	// Owner only: linPEAS output can contain credentials.
	if err := os.WriteFile(filename, []byte(logs), 0o600); err != nil {
		slog.Error("error writing logs", "error", err)
		return err
	}
	slog.Info("logs written", "filename", filename, "length", len(logs))
	return nil
}
