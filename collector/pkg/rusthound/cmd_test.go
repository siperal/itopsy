// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package rusthound

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveOldExports(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"20240305_users.json", "20240305_groups.JSON", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeOldExports(dir); err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 1 || left[0].Name() != "notes.txt" {
		t.Fatalf("left over: %v", left)
	}
}
