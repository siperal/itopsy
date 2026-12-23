// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package spdx

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

var relSanitizer = regexp.MustCompile(`[^A-Za-z0-9_]`)

// sanitizeRelType makes an SPDX relationship type safe to inline into Cypher.
// SPDX values are already uppercase snake_case, but we defend anyway.
func sanitizeRelType(t string) string {
	s := strings.ToUpper(strings.TrimSpace(t))
	s = relSanitizer.ReplaceAllString(s, "_")
	if s == "" {
		return "RELATED_TO"
	}
	if s[0] >= '0' && s[0] <= '9' {
		s = "R_" + s
	}
	return s
}

// run executes one auto-commit statement and waits for its result. Errors
// such as constraint violations only surface when the result is consumed.
func run(ctx context.Context, session neo4j.SessionWithContext, query string, params map[string]any) error {
	res, err := session.Run(ctx, query, params)
	if err != nil {
		return err
	}
	_, err = res.Consume(ctx)
	return err
}

// runInBatches executes a Cypher query with `UNWIND $rows AS row` in chunks.
func runInBatches(
	ctx context.Context,
	session neo4j.SessionWithContext,
	query string,
	rows []map[string]any,
	batchSize int,
) error {
	if batchSize <= 0 {
		batchSize = 500
	}
	for i := 0; i < len(rows); i += batchSize {
		end := i + batchSize
		if end > len(rows) {
			end = len(rows)
		}
		if err := run(ctx, session, query, map[string]any{"rows": rows[i:end]}); err != nil {
			return fmt.Errorf("batch [%d:%d]: %w", i, end, err)
		}
	}
	return nil
}

func packageToRow(p Package) map[string]any {
	row := map[string]any{
		"spdxID":           p.SPDXID,
		"name":             p.Name,
		"version":          p.VersionInfo,
		"supplier":         p.Supplier,
		"downloadLocation": p.DownloadLocation,
		"filesAnalyzed":    p.FilesAnalyzed,
		"sourceInfo":       p.SourceInfo,
		"licenseConcluded": p.LicenseConcluded,
		"licenseDeclared":  p.LicenseDeclared,
		"copyrightText":    p.CopyrightText,
		"sha1":             "",
		"sha256":           "",
		"md5":              "",
		"purl":             "",
	}
	for _, c := range p.Checksums {
		switch strings.ToUpper(c.Algorithm) {
		case "SHA1":
			row["sha1"] = c.ChecksumValue
		case "SHA256":
			row["sha256"] = c.ChecksumValue
		case "MD5":
			row["md5"] = c.ChecksumValue
		}
	}
	for _, ref := range p.ExternalRefs {
		if ref.ReferenceType == "purl" {
			row["purl"] = ref.ReferenceLocator
		}
	}
	return row
}

func fileToRow(f SPDXFile) map[string]any {
	types := f.FileTypes
	if types == nil {
		types = []string{}
	}
	lics := f.LicenseInfoInFiles
	if lics == nil {
		lics = []string{}
	}
	row := map[string]any{
		"spdxID":             f.SPDXID,
		"fileName":           f.FileName,
		"fileTypes":          types,
		"licenseConcluded":   f.LicenseConcluded,
		"licenseInfoInFiles": lics,
		"copyrightText":      f.CopyrightText,
		"sha1":               "",
		"sha256":             "",
		"md5":                "",
	}
	for _, c := range f.Checksums {
		switch strings.ToUpper(c.Algorithm) {
		case "SHA1":
			row["sha1"] = c.ChecksumValue
		case "SHA256":
			row["sha256"] = c.ChecksumValue
		case "MD5":
			row["md5"] = c.ChecksumValue
		}
	}
	return row
}
