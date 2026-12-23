// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package rusthound

import (
	"context"
	"log/slog"

	"siperal.com/itopsy/collector/pkg/config"
)

func Run(ctx context.Context, cfg config.Config) error {
	slog.Info("rusthound collection starts")

	return cmd(ctx, cfg)
}
