// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package correlate

import (
	"context"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Links between Active Directory and Entra ID (package azure):
//
//	(:User)-[:SyncedToEntraUser]->(:AZUser)  and  (:AZUser)-[:SyncedToADUser]->(:User)
//	    the Entra user's onPremisesSecurityIdentifier is the AD user's SID (exact)
//	(:Computer)-[:ENTRA_DEVICE {method: "hostname"}]->(:AZDevice)
//	    a hybrid-joined device (trustType ServerAd) whose name is the short
//	    name of exactly one AD computer
//
// The user edges carry BloodHound CE's names, so attack paths can cross
// from the directory to the cloud: control of a synced AD user is control
// of its Entra user.
const (
	qLinkEntraUsers = `
MATCH (a:AZUser) WHERE a.onpremisessecurityidentifier IS NOT NULL
MATCH (u:User {objectid: a.onpremisessecurityidentifier})
MERGE (u)-[r1:SyncedToEntraUser]->(a)
SET r1.run = $run
MERGE (a)-[r2:SyncedToADUser]->(u)
SET r2.run = $run
RETURN count(DISTINCT a) AS n`

	qLinkEntraDevices = `
MATCH (d:AZDevice) WHERE toLower(coalesce(d.trusttype, '')) = 'serverad'
MATCH (c:Computer) WHERE split(c.name, '.')[0] = d.name
WITH d, collect(c) AS cs
WHERE size(cs) = 1
WITH d, cs[0] AS c
MERGE (c)-[r:ENTRA_DEVICE]->(d)
SET r.run = $run, r.method = 'hostname'
RETURN count(r) AS n`

	qPruneEntra = `
MATCH ()-[r]->()
WHERE type(r) IN ['SyncedToEntraUser', 'SyncedToADUser', 'ENTRA_DEVICE'] AND r.run <> $run
DELETE r`
)

// linkEntra maintains the AD ↔ Entra ID links. It is cheap when there is
// no Entra data: both queries start from AZ labels.
func linkEntra(ctx context.Context, tx neo4j.ManagedTransaction, run string) (users, devices int, err error) {
	count := func(q string) (int, error) {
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
	if users, err = count(qLinkEntraUsers); err != nil {
		return
	}
	if devices, err = count(qLinkEntraDevices); err != nil {
		return
	}
	r, err := tx.Run(ctx, qPruneEntra, map[string]any{"run": run})
	if err == nil {
		_, err = r.Consume(ctx)
	}
	return
}
