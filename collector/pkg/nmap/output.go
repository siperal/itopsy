// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"encoding/json"
	"log/slog"
	"os"

	_nmap "github.com/Ullaakut/nmap/v4"
)

// saveResultsToJSON flushes collected struct slices to a local JSON file
func saveResultsToJSON(results []*_nmap.Run) error {
	jsonData, err := json.Marshal(results)
	if err != nil {
		return err
	}

	err = os.WriteFile(OUTPUT_FILE, jsonData, 0o600)
	if err != nil {
		return err
	}
	slog.Info("nmap results saved", "filename", OUTPUT_FILE)
	return nil
}
