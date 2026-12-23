// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package syft

import (
	"context"
	"fmt"
	"log/slog"

	"siperal.com/itopsy/collector/pkg/term"
)

// cmd executes the binary and generates an SBOM for a target image/directory and saves it to a file
func cmd(ctx context.Context, target string) error {
	program, err := term.Resolve("syft")
	if err != nil {
		return err
	}
	slog.Debug("executing syft...", "target", target)
	if err := term.Execute(
		ctx,
		"syft",
		program,
		[]string{
			"scan", target,
			"-q",
			"-o", fmt.Sprintf("cyclonedx-json=%s/%s", OUTPUT_FOLDER, OUTPUT_CYCLONEDX),
			"-o", fmt.Sprintf("spdx-json=%s/%s", OUTPUT_FOLDER, OUTPUT_SPDX),
		},
	); err != nil {
		return err
	}
	slog.Debug("syft command executed")
	return nil
}
