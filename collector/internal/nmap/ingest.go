// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package nmap

import (
	"context"
	"net/netip"
	"path/filepath"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/pkg/host"
)

// IngestNmapRun writes one nmap run into Memgraph as a single atomic transaction.
//
// Semantics ("latest state, overwrite"):
//   - Observed attributes overwrite stored ones; attributes absent from this scan are kept
//     (a scan without -O / -sV is not evidence that the OS / version disappeared).
//   - Open ports are reconciled against the *scanned* port set only: a Service is deleted
//     when its port was scanned this run and is no longer open. Ports outside the scanned set
//     are untouched.
//   - HAS_IP edges are reconciled within the scanned subnets, and an IP has one owner at a time.
//   - An observation older than the stored Host.last_seen is skipped (out-of-order ingestion).
//   - Hosts that are absent from the run are NOT marked down; compare Host.last_seen with
//     Subnet.last_scanned at query time.
//
// The closure passed to ExecuteWrite can be retried by the driver; everything inside is idempotent.
func IngestNmap(ctx context.Context, dir string, session neo4j.SessionWithContext, host host.Host) (IngestSummary, error) {
	summary := IngestSummary{
		HostsWritten:     0,
		HostsSkipped:     0,
		ServicesUpserted: 0,
		Warnings:         make([]string, 0),
	}

	runs, err := LoadRuns(dir)
	if err != nil {
		return summary, err
	}

	if session != nil {
		ensureIndexes(ctx, session)
	}

	opts := IngestOptions{
		Subnets: make([]netip.Prefix, 0),
	}

	for _, run := range runs {
		plan, planWarns := buildPlan(&run, host, opts)
		summary.Warnings = append(summary.Warnings, planWarns...)

		if len(plan.Hosts) == 0 && len(plan.Subnets) == 0 {
			continue
		}

		warns, err := AppendCQLLog(filepath.Join(dir, NMAP_OUTPUT), &run, host, opts)
		if err != nil {
			return summary, err
		}
		summary.Warnings = append(summary.Warnings, warns...)

		if session != nil {
			var res writeResult
			_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
				var err error
				res, err = writePlan(ctx, tx, plan)
				return nil, err
			})
			if err != nil {
				return summary, err
			}

			summary.HostsWritten = summary.HostsWritten + res.hostsWritten
			summary.HostsSkipped = summary.HostsSkipped + res.hostsSkipped
			summary.ServicesUpserted = summary.ServicesUpserted + res.servicesUpserted
			summary.Warnings = append(summary.Warnings, res.warnings...)
		}

	}
	return summary, nil
}
