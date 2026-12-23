// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package peass

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"

	"siperal.com/itopsy/collector/pkg/config"
	"siperal.com/itopsy/collector/pkg/term"
)

// cmd executes linpeas / winPEAS. Output is captured by term.Execute into
// intel/peass.log (exec does not go through a shell, so no redirection here).
func cmd(ctx context.Context, cfg config.Config) error {
	var program string
	var args []string
	switch runtime.GOOS {
	case "linux":
		script, err := term.Resolve("linpeas.sh")
		if err != nil {
			return err
		}
		program, args = "/bin/sh", []string{script}
	case "windows":
		script, err := term.Resolve("winPEAS.bat")
		if err != nil {
			return err
		}
		program, args = "cmd.exe", []string{"/C", script}
	default:
		return fmt.Errorf("peass: unsupported platform %s", runtime.GOOS)
	}

	if cfg.Peass.Stealth {
		args = append(args, "-s")
	}
	args = append(args, "-N") // no colours: keeps the log parseable

	slog.Debug("executing peass...", "program", program, "args", args)
	if err := term.ExecuteQuiet(ctx, OUTPUT_ID, program, args); err != nil {
		return err
	}
	slog.Debug("peass command executed")
	return nil
}
