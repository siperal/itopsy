// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
)

// verifyNmapCapabilities checks if nmap has cap_net_raw and cap_net_admin assigned.
func verifyNmapCapabilities(nmapPath string) error {
	if os.Geteuid() == 0 {
		return nil
	}

	// Resolve symlinks to get the real binary path
	realPath, err := os.Readlink(nmapPath)
	if err == nil {
		// If it was a relative symlink, resolve it relative to nmap's directory
		if !strings.HasPrefix(realPath, "/") {
			realPath = nmapPath[:strings.LastIndex(nmapPath, "/")+1] + realPath
		}
		nmapPath = realPath
	}

	// 2. Execute getcap to read the file capabilities
	cmd := exec.Command("getcap", nmapPath)
	var out bytes.Buffer
	cmd.Stdout = &out

	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to run getcap on %s: %w", nmapPath, err)
	}

	output := out.String()
	slog.Debug("getcap output", "path", nmapPath, "output", strings.TrimSpace(output))

	// 3. Verify the required capabilities are present in the output string
	hasNetRaw := strings.Contains(output, "cap_net_raw")
	hasNetAdmin := strings.Contains(output, "cap_net_admin")

	if !hasNetRaw || !hasNetAdmin {
		return fmt.Errorf("nmap binary at %s is missing vital capabilities. Found output: %q", nmapPath, strings.TrimSpace(output))
	}

	return nil
}
