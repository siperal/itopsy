// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package term

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
)

// BinDir is where the agent keeps third-party programs it downloaded from
// the hub (./bin by default).
var BinDir = "./bin"

// Resolve finds an external program: first in BinDir, then on PATH.
// It never panics; a missing tool only disables the collectors that need it.
func Resolve(name string) (string, error) {
	candidates := []string{filepath.Join(BinDir, name)}
	if runtime.GOOS == "windows" {
		candidates = append([]string{filepath.Join(BinDir, name+".exe")}, candidates...)
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			return p, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s binary not found in %s or PATH (install it on the hub's Tools page, or run: itopsy-collector tools install)", name, BinDir)
}

// Available reports whether a program can be resolved.
func Available(name string) bool {
	_, err := Resolve(name)
	return err == nil
}
