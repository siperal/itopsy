// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package vex ingests VEX (Vulnerability Exploitability eXchange) documents:
// statements that a product is, or is not, affected by a vulnerability.
//
// Accepted formats: OpenVEX (https://openvex.dev) and CycloneDX VEX (a
// CycloneDX JSON document with a "vulnerabilities" array).
//
// Graph model
//
//	(:VexStatement {id, vuln, product, status, justification, detail, source, timestamp, updated_at})
//	(:Component)-[:HAS_VULNERABILITY {vex_status, vex_justification, vex_detail, vex_source}]->(:Vulnerability)
//
// Statements are global: they apply to every device with a matching
// component. product is a purl without qualifiers; with no version it covers
// every version. A statement is keyed by vuln + product, and a newer one
// replaces it, so a later "affected" or "under_investigation" undoes a
// "not_affected". Apply copies the statements onto the vulnerability
// matches; it runs on every ingestion, after grype, so matches found later
// are covered too.
package vex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

const INPUT = "vex.json"

// Status values (OpenVEX vocabulary).
const (
	NotAffected        = "not_affected"
	Affected           = "affected"
	Fixed              = "fixed"
	UnderInvestigation = "under_investigation"
)

type Statement struct {
	Vuln          string `json:"vuln"`
	Product       string `json:"product"`
	Status        string `json:"status"`
	Justification string `json:"justification,omitempty"`
	Detail        string `json:"detail,omitempty"`
	Source        string `json:"source,omitempty"`
	Timestamp     string `json:"timestamp,omitempty"`
}

// ---------------------------------------------------------------------------
// Parsing

type openVEX struct {
	Context    string `json:"@context"`
	ID         string `json:"@id"`
	Author     string `json:"author"`
	Timestamp  string `json:"timestamp"`
	Statements []struct {
		Vulnerability struct {
			Name    string   `json:"name"`
			ID      string   `json:"@id"`
			Aliases []string `json:"aliases"`
		} `json:"vulnerability"`
		Products []struct {
			ID            string                `json:"@id"`
			Identifiers   struct{ Purl string } `json:"identifiers"`
			Subcomponents []struct {
				ID          string                `json:"@id"`
				Identifiers struct{ Purl string } `json:"identifiers"`
			} `json:"subcomponents"`
		} `json:"products"`
		Status          string `json:"status"`
		Justification   string `json:"justification"`
		ImpactStatement string `json:"impact_statement"`
		ActionStatement string `json:"action_statement"`
		StatusNotes     string `json:"status_notes"`
		Timestamp       string `json:"timestamp"`
	} `json:"statements"`
}

type cdxVEX struct {
	BomFormat    string `json:"bomFormat"`
	SerialNumber string `json:"serialNumber"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
	} `json:"metadata"`
	Components      []cdxComponent `json:"components"`
	Vulnerabilities []struct {
		ID         string `json:"id"`
		References []struct {
			ID string `json:"id"`
		} `json:"references"`
		Analysis struct {
			State         string   `json:"state"`
			Justification string   `json:"justification"`
			Response      []string `json:"response"`
			Detail        string   `json:"detail"`
			LastUpdated   string   `json:"lastUpdated"`
		} `json:"analysis"`
		Affects []struct {
			Ref string `json:"ref"`
		} `json:"affects"`
	} `json:"vulnerabilities"`
}

type cdxComponent struct {
	BomRef     string         `json:"bom-ref"`
	Purl       string         `json:"purl"`
	Components []cdxComponent `json:"components"`
}

// Parse reads an OpenVEX or CycloneDX VEX document.
func Parse(raw []byte) ([]Statement, error) {
	var probe struct {
		Context   string `json:"@context"`
		BomFormat string `json:"bomFormat"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("vex: %w", err)
	}
	switch {
	case strings.Contains(probe.Context, "openvex"):
		return parseOpenVEX(raw)
	case probe.BomFormat == "CycloneDX":
		return parseCycloneDX(raw)
	}
	return nil, errors.New("vex: not an OpenVEX or CycloneDX VEX document")
}

func parseOpenVEX(raw []byte) ([]Statement, error) {
	var d openVEX
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("openvex: %w", err)
	}
	source := firstNonEmpty(d.Author, d.ID, "OpenVEX")
	var out []Statement
	for _, s := range d.Statements {
		status := strings.ToLower(strings.TrimSpace(s.Status))
		if !validStatus(status) {
			continue
		}
		vulns := []string{firstNonEmpty(s.Vulnerability.Name, s.Vulnerability.ID)}
		vulns = append(vulns, s.Vulnerability.Aliases...)
		var products []string
		for _, p := range s.Products {
			// A product with subcomponents: the statement is about the
			// subcomponents (the packages inside the product).
			if len(p.Subcomponents) > 0 {
				for _, sc := range p.Subcomponents {
					products = append(products, firstNonEmpty(sc.Identifiers.Purl, sc.ID))
				}
				continue
			}
			products = append(products, firstNonEmpty(p.Identifiers.Purl, p.ID))
		}
		detail := firstNonEmpty(s.ImpactStatement, s.ActionStatement, s.StatusNotes)
		for _, v := range vulns {
			for _, p := range products {
				out = appendStatement(out, Statement{
					Vuln: v, Product: p, Status: status, Justification: s.Justification,
					Detail: detail, Source: source, Timestamp: firstNonEmpty(s.Timestamp, d.Timestamp),
				})
			}
		}
	}
	return out, nil
}

// cdxStatus maps CycloneDX analysis states to the OpenVEX vocabulary.
var cdxStatus = map[string]string{
	"not_affected":           NotAffected,
	"false_positive":         NotAffected,
	"resolved":               Fixed,
	"resolved_with_pedigree": Fixed,
	"exploitable":            Affected,
	"in_triage":              UnderInvestigation,
}

func parseCycloneDX(raw []byte) ([]Statement, error) {
	var d cdxVEX
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("cyclonedx vex: %w", err)
	}
	refs := map[string]string{}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			if c.BomRef != "" && c.Purl != "" {
				refs[c.BomRef] = c.Purl
			}
			walk(c.Components)
		}
	}
	walk(d.Components)
	source := firstNonEmpty(d.SerialNumber, "CycloneDX VEX")
	var out []Statement
	for _, v := range d.Vulnerabilities {
		status, ok := cdxStatus[v.Analysis.State]
		if !ok {
			continue
		}
		vulns := []string{v.ID}
		for _, r := range v.References {
			vulns = append(vulns, r.ID)
		}
		for _, a := range v.Affects {
			ref := a.Ref
			// "urn:cdx:<serial>/<version>#<bom-ref>" points into another BOM.
			if i := strings.LastIndex(ref, "#"); strings.HasPrefix(ref, "urn:cdx:") && i >= 0 {
				ref = ref[i+1:]
			}
			if p, ok := refs[ref]; ok {
				ref = p
			}
			for _, id := range vulns {
				out = appendStatement(out, Statement{
					Vuln: id, Product: ref, Status: status, Justification: v.Analysis.Justification,
					Detail: v.Analysis.Detail, Source: source, Timestamp: firstNonEmpty(v.Analysis.LastUpdated, d.Metadata.Timestamp),
				})
			}
		}
	}
	return out, nil
}

// appendStatement keeps statements that name a vulnerability and a package
// purl; anything else cannot be matched against the graph.
func appendStatement(out []Statement, s Statement) []Statement {
	s.Vuln = strings.TrimSpace(s.Vuln)
	s.Product = ProductKey(strings.TrimSpace(s.Product))
	if s.Vuln == "" || !strings.HasPrefix(s.Product, "pkg:") || len(s.Vuln) > 200 || len(s.Product) > 1000 {
		return out
	}
	s.Detail = truncate(s.Detail, 2000)
	s.Justification = truncate(s.Justification, 200)
	s.Source = truncate(s.Source, 300)
	return append(out, s)
}

// ProductKey reduces a purl to type/namespace/name[@version]: qualifiers
// (arch, distro, package-id…) and subpath are dropped, so a statement about
// pkg:deb/debian/openssl@3.0.11 matches the component
// pkg:deb/debian/openssl@3.0.11?arch=amd64&distro=debian-12.
func ProductKey(p string) string {
	p, _, _ = strings.Cut(p, "#")
	p, _, _ = strings.Cut(p, "?")
	return p
}

func validStatus(s string) bool {
	switch s {
	case NotAffected, Affected, Fixed, UnderInvestigation:
		return true
	}
	return false
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ---------------------------------------------------------------------------
// Graph

const (
	qUpsert = `
UNWIND $rows AS row
MERGE (s:VexStatement {id: row.id})
WITH s, row
WHERE s.timestamp IS NULL OR row.timestamp = '' OR row.timestamp >= s.timestamp
SET s.vuln = row.vuln, s.product = row.product, s.status = row.status,
    s.justification = row.justification, s.detail = row.detail, s.source = row.source,
    s.timestamp = row.timestamp, s.updated_at = $now`

	qReset = `
MATCH (:Component)-[e:HAS_VULNERABILITY]->(:Vulnerability)
WHERE e.vex_status IS NOT NULL
REMOVE e.vex_status, e.vex_justification, e.vex_detail, e.vex_source`

	// The component key drops qualifiers and subpath (see ProductKey); a
	// versionless statement covers every version. The vulnerability may be
	// named by its id or one of its aliases (e.g. a CVE for a GHSA match).
	// A versioned statement wins over a versionless one, then the newest.
	qApply = `
MATCH (s:VexStatement)
MATCH (v:Vulnerability) WHERE v.id = s.vuln OR s.vuln IN coalesce(v.aliases, [])
MATCH (c:Component)-[e:HAS_VULNERABILITY]->(v)
WITH e, s, split(split(c.id, '#')[0], '?')[0] AS key
WHERE s.product = key OR s.product = split(key, '@')[0]
WITH e, s ORDER BY CASE WHEN s.product CONTAINS '@' THEN 0 ELSE 1 END, s.timestamp DESC
WITH e, collect(s)[0] AS s
SET e.vex_status = s.status, e.vex_justification = s.justification,
    e.vex_detail = s.detail, e.vex_source = s.source
RETURN count(e) AS n`
)

// Ingest stores the statements of dir/vex.json, if there is one, then
// applies all statements to the vulnerability matches.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext) (stored int, applied int, err error) {
	if session == nil {
		return 0, 0, errors.New("vex: graph db session required")
	}
	var stmts []Statement
	raw, err := os.ReadFile(filepath.Join(dir, INPUT))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return 0, 0, err
	default:
		if stmts, err = Parse(raw); err != nil {
			return 0, 0, err
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	rows := make([]any, 0, len(stmts))
	for _, s := range stmts {
		rows = append(rows, map[string]any{
			"id": s.Vuln + "|" + s.Product, "vuln": s.Vuln, "product": s.Product, "status": s.Status,
			"justification": s.Justification, "detail": s.Detail, "source": s.Source, "timestamp": s.Timestamp,
		})
	}
	res, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		for i := 0; i < len(rows); i += 500 {
			r, err := tx.Run(ctx, qUpsert, map[string]any{"rows": rows[i:min(i+500, len(rows))], "now": now})
			if err != nil {
				return nil, err
			}
			if _, err := r.Consume(ctx); err != nil {
				return nil, err
			}
		}
		r, err := tx.Run(ctx, qReset, nil)
		if err != nil {
			return nil, err
		}
		if _, err := r.Consume(ctx); err != nil {
			return nil, err
		}
		if r, err = tx.Run(ctx, qApply, nil); err != nil {
			return nil, err
		}
		rec, err := r.Single(ctx)
		if err != nil {
			return nil, err
		}
		n, _ := rec.Get("n")
		return n, nil
	})
	if err != nil {
		return 0, 0, err
	}
	n, _ := res.(int64)
	return len(stmts), int(n), nil
}
