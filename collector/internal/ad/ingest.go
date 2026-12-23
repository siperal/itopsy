// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package ad

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Serialize and import/save data in parallel
func IngestAd(ctx context.Context, dir string, session neo4j.SessionWithContext) error {
	slog.Info("ingesting ad data...")
	if session == nil {
		return fmt.Errorf("ad: graph db session required")
	}
	folder := filepath.Join(dir, AD_INPUT_FOLDER)

	im := NewImporter(ctx, session)
	im.EnsureIndexes()

	files, err := filepath.Glob(filepath.Join(folder, "*.json"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no .json files found in %s: %w", folder, os.ErrNotExist)
	}

	for _, path := range files {
		if err := importFile(im, path); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}

	log.Println("all node files imported, flushing edges...")
	return im.Flush()
}
