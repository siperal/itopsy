// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package syft

import (
	"context"
	"log/slog"
	"os"
)

func Host(ctx context.Context, dir string) (err error) {
	if dir == "" {
		if dir, err = os.UserHomeDir(); err != nil {
			return err
		}
	}
	slog.Info("syft host collection starts", "dir", dir)
	return cmd(ctx, dir)
}
