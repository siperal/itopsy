// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package spdx

import (
	"context"
	"fmt"
	"log"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// ---------------------------------------------------------------------------
// Import steps
// ---------------------------------------------------------------------------

func ensureIndexes(ctx context.Context, session neo4j.SessionWithContext) error {
	stmts := []string{
		// A single index on the shared label lets every relationship lookup
		// resolve both endpoints in O(1).
		"CREATE INDEX ON :SPDXElement(spdxID);",
		// Helpful secondary indexes for querying.
		"CREATE INDEX ON :Package(name);",
		"CREATE INDEX ON :Package(purl);",
		"CREATE INDEX ON :File(fileName);",
	}
	for _, s := range stmts {
		if err := run(ctx, session, s, nil); err != nil {
			// Index already existing is fine; log and continue.
			log.Printf("index notice: %v", err)
		}
	}
	return nil
}

func importDocument(ctx context.Context, session neo4j.SessionWithContext, d *SPDXDocument) error {
	const q = `
		MERGE (doc:SPDXElement:SPDXDocument {spdxID: $spdxID})
		SET doc.name               = $name,
		    doc.spdxVersion        = $spdxVersion,
		    doc.dataLicense        = $dataLicense,
		    doc.documentNamespace  = $documentNamespace,
		    doc.licenseListVersion = $licenseListVersion,
		    doc.creators           = $creators,
		    doc.created            = $created
	`
	return run(ctx, session, q, map[string]any{
		"spdxID":             d.SPDXID,
		"name":               d.Name,
		"spdxVersion":        d.SPDXVersion,
		"dataLicense":        d.DataLicense,
		"documentNamespace":  d.DocumentNamespace,
		"licenseListVersion": d.CreationInfo.LicenseListVersion,
		"creators":           d.CreationInfo.Creators,
		"created":            d.CreationInfo.Created,
	})
}

func importPackages(
	ctx context.Context,
	session neo4j.SessionWithContext,
	pkgs []Package,
	batch int,
) error {
	if len(pkgs) == 0 {
		return nil
	}
	const q = `
		UNWIND $rows AS row
		MERGE (p:SPDXElement:Package {spdxID: row.spdxID})
		SET p.name             = row.name,
		    p.version          = row.version,
		    p.supplier         = row.supplier,
		    p.downloadLocation = row.downloadLocation,
		    p.filesAnalyzed    = row.filesAnalyzed,
		    p.sourceInfo       = row.sourceInfo,
		    p.licenseConcluded = row.licenseConcluded,
		    p.licenseDeclared  = row.licenseDeclared,
		    p.copyrightText    = row.copyrightText,
		    p.sha1             = row.sha1,
		    p.sha256           = row.sha256,
		    p.md5              = row.md5,
		    p.purl             = row.purl
	`
	rows := make([]map[string]any, 0, len(pkgs))
	for _, p := range pkgs {
		rows = append(rows, packageToRow(p))
	}
	return runInBatches(ctx, session, q, rows, batch)
}

func importFiles(
	ctx context.Context,
	session neo4j.SessionWithContext,
	files []SPDXFile,
	batch int,
) error {
	if len(files) == 0 {
		return nil
	}
	const q = `
		UNWIND $rows AS row
		MERGE (f:SPDXElement:File {spdxID: row.spdxID})
		SET f.fileName           = row.fileName,
		    f.fileTypes          = row.fileTypes,
		    f.licenseConcluded   = row.licenseConcluded,
		    f.licenseInfoInFiles = row.licenseInfoInFiles,
		    f.copyrightText      = row.copyrightText,
		    f.sha1               = row.sha1,
		    f.sha256             = row.sha256,
		    f.md5                = row.md5
	`
	rows := make([]map[string]any, 0, len(files))
	for _, f := range files {
		rows = append(rows, fileToRow(f))
	}
	return runInBatches(ctx, session, q, rows, batch)
}

func importRelationships(
	ctx context.Context,
	session neo4j.SessionWithContext,
	rels []Relationship,
	batch int,
) error {
	if len(rels) == 0 {
		return nil
	}
	// Cypher doesn't allow parameterized relationship types, so group by type
	// and emit one UNWIND query per group.
	groups := make(map[string][]map[string]any)
	for _, r := range rels {
		rt := sanitizeRelType(r.RelationshipType)
		groups[rt] = append(groups[rt], map[string]any{
			"from": r.SPDXElementID,
			"to":   r.RelatedSPDXElement,
		})
	}

	for relType, rows := range groups {
		query := fmt.Sprintf(`
        UNWIND $rows AS row
        MERGE (a:SPDXElement {spdxID: row.from})
        MERGE (b:SPDXElement {spdxID: row.to})
          ON CREATE SET b.unresolved = true
        MERGE (a)-[:%s]->(b)
    `, relType) // <-- relType actually used
		if err := runInBatches(ctx, session, query, rows, batch); err != nil {
			return fmt.Errorf("relationship type %q: %w", relType, err)
		}
		log.Printf("relationships: imported %d x %s", len(rows), relType)
	}
	return nil
}
