// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/correlate"
)

// TestGraph runs against a disposable Memgraph: ITOPSY_TEST_GRAPHDB_URI=bolt://127.0.0.1:17687.
// It refuses a database that already holds data, and empties it afterwards.
func TestGraph(t *testing.T) {
	uri := os.Getenv("ITOPSY_TEST_GRAPHDB_URI")
	if uri == "" {
		t.Skip("ITOPSY_TEST_GRAPHDB_URI not set")
	}
	ctx := context.Background()
	drv, err := neo4j.NewDriverWithContext(uri, neo4j.NoAuth())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = drv.Close(ctx) })
	query := func(q string) []*neo4j.Record {
		t.Helper()
		res, err := neo4j.ExecuteQuery(ctx, drv, q, nil, neo4j.EagerResultTransformer)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return res.Records
	}
	count := func(q string) int64 {
		t.Helper()
		n, _ := query(q)[0].Get("n")
		return n.(int64)
	}
	if n := count(`MATCH (n) RETURN count(n) AS n`); n != 0 {
		t.Fatalf("the test database holds %d nodes; use an empty one", n)
	}
	t.Cleanup(func() { query(`MATCH (n) DETACH DELETE n`) })
	// A host nmap found at the web server's public address, and an agent on the database server.
	query(`CREATE (:Host {id: 'h1'})-[:HAS_IP]->(:IPAddress {address: '34.76.1.2'}),
	              (:Device {id: 'db-1', hostname: 'db-1', ips: ['10.132.0.3']})`)

	raw, err := os.ReadFile("testdata/prod.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, Folder), 0o700)
	write := func() {
		b, _ := json.Marshal(doc)
		if err := os.WriteFile(filepath.Join(dir, Folder, "prod.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	s := drv.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer s.Close(ctx)
	ingest := func() Stats {
		t.Helper()
		st, err := Ingest(ctx, dir, s)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := ingest()
	if st.Projects != 2 || st.Instances != 3 || st.Exposed != 1 || st.ServiceAccounts != 3 || st.Buckets != 3 || st.Unresolved != 0 {
		t.Errorf("stats = %s", st)
	}
	ingest()
	if n := count(`MATCH ()-[r]->() WHERE type(r) STARTS WITH 'GCP' RETURN count(r) AS n`); n != int64(st.Edges) {
		t.Errorf("relationships after a second import = %d, want %d", n, st.Edges)
	}
	if n := count(`MATCH (o:GCPOrganization)-[:GCPContains]->(:GCPFolder)-[:GCPContains]->(:GCPProject)-[:GCPContains]->(:GCPInstance) RETURN count(DISTINCT o) AS n`); n != 1 {
		t.Errorf("hierarchy: %d", n)
	}
	if n := count(`MATCH (:GCPUser {name: 'contractor@gmail.com', stub: true, domain: 'gmail.com'})-[:GCPOwner]->(:GCPProject) RETURN count(*) AS n`); n != 1 {
		t.Errorf("external owner: %d", n)
	}
	if n := count(`MATCH (:GCPInstance {name: 'web-1', internet_exposed: true})-[:GCPRunsAs]->(:GCPServiceAccount {privileged: true})-[:GCPEditor]->(:GCPProject) RETURN count(*) AS n`); n != 1 {
		t.Errorf("exposed instance with an editor identity: %d", n)
	}

	cs, err := correlate.Run(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(`MATCH (:Host {id: 'h1'})-[:CLOUD_INSTANCE]->(:GCPInstance {name: 'web-1'}) RETURN count(*) AS n`); n != 1 {
		t.Errorf("host ↔ web-1: %d (%s)", n, cs)
	}
	if n := count(`MATCH (:Device {id: 'db-1'})-[:CLOUD_INSTANCE]->(:GCPInstance {name: 'db-1'}) RETURN count(*) AS n`); n != 1 {
		t.Errorf("device ↔ db-1: %d (%s)", n, cs)
	}

	// A later snapshot: the public bucket deleted, the contractor removed,
	// and the instances of prod-app-1 not readable this time.
	doc["buckets"] = doc["buckets"].([]any)[:1]
	for _, p := range doc["policies"].([]any) {
		pol := p.(map[string]any)
		if pol["resource"] != "projects/prod-app-1" {
			continue
		}
		pol["bindings"].([]any)[1].(map[string]any)["members"] = []any{"user:admin@example.com"}
	}
	var keepInstances []any
	for _, in := range doc["instances"].([]any) {
		if in.(map[string]any)["project"] != "prod-app-1" {
			keepInstances = append(keepInstances, in)
		}
	}
	doc["instances"] = keepInstances
	doc["errors"] = []any{"instances projects/prod-app-1: PERMISSION_DENIED: denied"}
	write()
	ingest()
	if n := count(`MATCH (b:GCPBucket) RETURN count(b) AS n`); n != 1 {
		t.Errorf("buckets after the sweep = %d", n)
	}
	if n := count(`MATCH (u:GCPUser {name: 'contractor@gmail.com'}) RETURN count(u) AS n`); n != 0 {
		t.Errorf("removed member still there: %d", n)
	}
	if n := count(`MATCH (i:GCPInstance {projectid: 'prod-app-1'})-[:GCPRunsAs]->() RETURN count(i) AS n`); n != 2 {
		t.Errorf("instances of a failed part removed: %d", n)
	}
}
