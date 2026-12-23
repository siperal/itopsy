// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package grype ingests an Anchore Grype JSON report.
//
// Graph model
//
//	(:Vulnerability {id, aliases, severity, severity_rank, cvss, description, data_source,
//	                 urls, fix_state, epss, kev, updated_at})
//	(:Component)-[:HAS_VULNERABILITY {fixed_in, fix_state, device_id}]->(:Vulnerability)
//
// Components are matched by canonical purl (the Component id written by the
// CycloneDX ingester). A finding for a component the graph does not know yet
// creates the component as a stub so nothing is lost.
package grype

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/cyclonedx"
	"siperal.com/itopsy/collector/pkg/host"
)

const GRYPE_INPUT = "grype.json"

type report struct {
	Matches []struct {
		Vulnerability struct {
			ID          string   `json:"id"`
			DataSource  string   `json:"dataSource"`
			Severity    string   `json:"severity"`
			URLs        []string `json:"urls"`
			Description string   `json:"description"`
			CVSS        []struct {
				Metrics struct {
					BaseScore float64 `json:"baseScore"`
				} `json:"metrics"`
			} `json:"cvss"`
			Fix struct {
				Versions []string `json:"versions"`
				State    string   `json:"state"`
			} `json:"fix"`
			EPSS []struct {
				EPSS float64 `json:"epss"`
			} `json:"epss"`
			KnownExploited []any `json:"knownExploited"`
		} `json:"vulnerability"`
		RelatedVulnerabilities []struct {
			ID          string `json:"id"`
			Description string `json:"description"`
			CVSS        []struct {
				Metrics struct {
					BaseScore float64 `json:"baseScore"`
				} `json:"metrics"`
			} `json:"cvss"`
		} `json:"relatedVulnerabilities"`
		Artifact struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
			PURL    string `json:"purl"`
		} `json:"artifact"`
	} `json:"matches"`
}

// SeverityRank orders severities for sorting/filtering in the UI.
func SeverityRank(s string) int64 {
	switch strings.ToLower(s) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "negligible":
		return 1
	}
	return 0
}

const (
	qVulns = `
UNWIND $rows AS row
MERGE (v:Vulnerability {id: row.id})
SET v.aliases = row.aliases, v.severity = row.severity, v.severity_rank = row.severity_rank, v.cvss = row.cvss,
    v.description = row.description, v.data_source = row.data_source, v.urls = row.urls,
    v.epss = row.epss, v.kev = row.kev, v.updated_at = $now`

	qLinks = `
UNWIND $rows AS row
MERGE (c:Component {id: row.purl})
ON CREATE SET c.name = row.name, c.version = row.version, c.purl = row.purl, c.stub = true
WITH c, row
MATCH (v:Vulnerability {id: row.vuln})
MERGE (c)-[e:HAS_VULNERABILITY]->(v)
SET e.fixed_in = row.fixed_in, e.fix_state = row.fix_state, e.device_id = $device, e.seen_at = $now`

	// Component nodes are shared between devices. When this device no longer
	// has a component but another one does, the finding still holds: hand it
	// over to that device, whose next report confirms or removes it.
	qHandOver = `
MATCH (c:Component)-[e:HAS_VULNERABILITY {device_id: $device}]->(:Vulnerability)
WHERE e.seen_at <> $now
OPTIONAL MATCH (d:Device)-[:HAS_ROOT]->(:RootComponent)-[:CONTAINS]->(c)
WITH e, collect(DISTINCT d.id) AS owners
WHERE size(owners) > 0 AND NOT ($device IN owners)
SET e.device_id = owners[0]`

	// Findings from an older report of the same device that no longer appear.
	qSweep = `
MATCH (:Component)-[e:HAS_VULNERABILITY {device_id: $device}]->(:Vulnerability)
WHERE e.seen_at <> $now
DELETE e`
)

// Ingest loads dir/grype.json into the graph.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext, h host.Host) (int, error) {
	if session == nil {
		return 0, errors.New("grype: graph db session required")
	}
	raw, err := os.ReadFile(filepath.Join(dir, GRYPE_INPUT))
	if err != nil {
		return 0, err
	}
	var r report
	if err := json.Unmarshal(raw, &r); err != nil {
		return 0, fmt.Errorf("grype: %w", err)
	}

	vulns := map[string]map[string]any{}
	var links []any
	for _, m := range r.Matches {
		v := m.Vulnerability
		if v.ID == "" || m.Artifact.PURL == "" {
			continue
		}
		desc := v.Description
		cvss := 0.0
		for _, c := range v.CVSS {
			cvss = max(cvss, c.Metrics.BaseScore)
		}
		for _, rv := range m.RelatedVulnerabilities {
			if desc == "" {
				desc = rv.Description
			}
			for _, c := range rv.CVSS {
				cvss = max(cvss, c.Metrics.BaseScore)
			}
		}
		epss := 0.0
		for _, e := range v.EPSS {
			epss = max(epss, e.EPSS)
		}
		// Related ids (e.g. the CVE of a GHSA match): VEX statements may use either.
		aliases := []any{}
		for _, rv := range m.RelatedVulnerabilities {
			if rv.ID != "" && rv.ID != v.ID {
				aliases = append(aliases, rv.ID)
			}
		}
		urls := make([]any, 0, len(v.URLs))
		for _, u := range v.URLs {
			urls = append(urls, u)
		}
		vulns[v.ID] = map[string]any{
			"id": v.ID, "severity": v.Severity, "severity_rank": SeverityRank(v.Severity),
			"cvss": cvss, "description": desc, "data_source": v.DataSource, "urls": urls,
			"epss": epss, "kev": len(v.KnownExploited) > 0, "aliases": aliases,
		}
		links = append(links, map[string]any{
			"purl": cyclonedx.CanonPurl(m.Artifact.PURL), "name": m.Artifact.Name, "version": m.Artifact.Version,
			"vuln": v.ID, "fixed_in": strings.Join(v.Fix.Versions, ", "), "fix_state": v.Fix.State,
		})
	}

	vrows := make([]any, 0, len(vulns))
	for _, v := range vulns {
		vrows = append(vrows, v)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	_, err = session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
		for i := 0; i < len(vrows); i += 500 {
			if _, err := run(ctx, tx, qVulns, map[string]any{"rows": vrows[i:min(i+500, len(vrows))], "now": now}); err != nil {
				return nil, err
			}
		}
		for i := 0; i < len(links); i += 500 {
			if _, err := run(ctx, tx, qLinks, map[string]any{"rows": links[i:min(i+500, len(links))], "now": now, "device": h.ID}); err != nil {
				return nil, err
			}
		}
		if _, err := run(ctx, tx, qHandOver, map[string]any{"device": h.ID, "now": now}); err != nil {
			return nil, err
		}
		return run(ctx, tx, qSweep, map[string]any{"device": h.ID, "now": now})
	})
	if err != nil {
		return 0, err
	}
	slog.Info("grype findings ingested", "vulnerabilities", len(vulns), "matches", len(links))
	return len(links), nil
}

func run(ctx context.Context, tx neo4j.ManagedTransaction, q string, p map[string]any) (any, error) {
	res, err := tx.Run(ctx, q, p)
	if err != nil {
		return nil, err
	}
	return res.Consume(ctx)
}
