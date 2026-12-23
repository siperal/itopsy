// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package correlate

import (
	"context"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Links between cloud instances (package aws: CloudInstance) and what the
// scanners and agents see:
//
//	(:Host)-[:CLOUD_INSTANCE {method: "ip"}]->(:CloudInstance)
//	    the host nmap found has an address of the instance (private or public)
//	(:Device)-[:CLOUD_INSTANCE {method: "ip"}]->(:CloudInstance)
//	    the machine an agent runs on reports a private address of the instance
//
// Private ranges repeat across VPCs and accounts, so an address counts only
// when exactly one running instance has it, and, for devices, exactly one
// device reports it.
const (
	qLinkCloudHosts = `
MATCH (i:CloudInstance) WHERE i.state = 'running'
UNWIND coalesce(i.ips, []) AS ip
WITH ip, collect(DISTINCT i) AS owners
WHERE size(owners) = 1
WITH ip, owners[0] AS i
MATCH (h:Host)-[:HAS_IP]->(:IPAddress {address: ip})
MERGE (h)-[r:CLOUD_INSTANCE]->(i)
SET r.run = $run, r.method = 'ip'
RETURN count(DISTINCT h) AS n`

	qLinkCloudDevices = `
MATCH (i:CloudInstance) WHERE i.state = 'running'
UNWIND coalesce(i.private_ips, []) AS ip
WITH ip, collect(DISTINCT i) AS owners
WHERE size(owners) = 1
WITH ip, owners[0] AS i
MATCH (d:Device) WHERE ip IN coalesce(d.ips, [])
WITH ip, i, collect(d) AS ds
WHERE size(ds) = 1
WITH i, ds[0] AS d
MERGE (d)-[r:CLOUD_INSTANCE]->(i)
SET r.run = $run, r.method = 'ip'
RETURN count(DISTINCT d) AS n`

	qPruneCloud = `
MATCH ()-[r:CLOUD_INSTANCE]->()
WHERE r.run <> $run
DELETE r`
)

// linkCloud maintains the cloud instance links; cheap without cloud data.
func linkCloud(ctx context.Context, tx neo4j.ManagedTransaction, run string) (hosts, devices int, err error) {
	if hosts, err = countRun(ctx, tx, qLinkCloudHosts, run); err != nil {
		return
	}
	if devices, err = countRun(ctx, tx, qLinkCloudDevices, run); err != nil {
		return
	}
	r, err := tx.Run(ctx, qPruneCloud, map[string]any{"run": run})
	if err == nil {
		_, err = r.Consume(ctx)
	}
	return
}

// countRun runs a query that returns one count n.
func countRun(ctx context.Context, tx neo4j.ManagedTransaction, q, run string) (int, error) {
	r, err := tx.Run(ctx, q, map[string]any{"run": run})
	if err != nil {
		return 0, err
	}
	rec, err := r.Single(ctx)
	if err != nil {
		return 0, err
	}
	n, _ := rec.Get("n")
	v, _ := n.(int64)
	return int(v), nil
}
