// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package spdx

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/pkg/host"
)

// Ingest loads dir/spdx.json into the graph and links the document to the
// device it was generated on: (:Device)-[:HAS_SPDX]->(:SPDXDocument).
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext, host host.Host) error {
	if session == nil {
		return errors.New("spdx: graph db session required")
	}
	input := filepath.Join(dir, SPDX_INPUT)
	raw, err := os.ReadFile(input)
	if err != nil {
		return err
	}

	var doc SPDXDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		slog.Error("parse SPDX", "error", err)
		return err
	}

	// Every SPDX document is called "SPDXRef-DOCUMENT": scope it to its
	// namespace so documents from different devices stay separate nodes.
	if doc.DocumentNamespace != "" {
		local := doc.SPDXID
		doc.SPDXID = local + "@" + doc.DocumentNamespace
		for i := range doc.Relationships {
			if doc.Relationships[i].SPDXElementID == local {
				doc.Relationships[i].SPDXElementID = doc.SPDXID
			}
			if doc.Relationships[i].RelatedSPDXElement == local {
				doc.Relationships[i].RelatedSPDXElement = doc.SPDXID
			}
		}
	}

	steps := []struct {
		name string
		fn   func() error
	}{
		{"indexes", func() error { return ensureIndexes(ctx, session) }},
		{"document", func() error { return importDocument(ctx, session, &doc) }},
		{"packages", func() error { return importPackages(ctx, session, doc.Packages, BATCH_SIZE) }},
		{"files", func() error { return importFiles(ctx, session, doc.Files, BATCH_SIZE) }},
		{"relationships", func() error { return importRelationships(ctx, session, doc.Relationships, BATCH_SIZE) }},
		{"device", func() error { return linkDevice(ctx, session, &doc, host.ID) }},
	}
	for _, s := range steps {
		slog.Debug("spdx step", "step", s.name)
		if err := s.fn(); err != nil {
			slog.Error(s.name, "error", err)
			return err
		}
	}

	slog.Info("spdx ingested", "packages", len(doc.Packages), "files", len(doc.Files), "relationships", len(doc.Relationships))
	return nil
}

func linkDevice(ctx context.Context, session neo4j.SessionWithContext, d *SPDXDocument, deviceID string) error {
	if deviceID == "" {
		return nil
	}
	return run(ctx, session, `
		MATCH (dev:Device {id: $device}), (doc:SPDXDocument {spdxID: $spdxID})
		MERGE (dev)-[:HAS_SPDX]->(doc)`,
		map[string]any{"device": deviceID, "spdxID": d.SPDXID})
}
