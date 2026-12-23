// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package aws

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
	// A host nmap found at the web server's address, and an agent on the database server.
	query(`CREATE (:Host {id: 'h1'})-[:HAS_IP]->(:IPAddress {address: '203.0.113.10'}),
	              (:Device {id: 'db01', hostname: 'db01', ips: ['10.0.2.7']})`)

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
	st, err := Ingest(ctx, dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if st.Accounts != 1 || st.Instances != 2 || st.Users != 3 || st.Roles != 4 || st.Buckets != 2 || st.Unresolved != 0 {
		t.Errorf("stats = %s", st)
	}
	cs, err := correlate.Run(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if cs.CloudHost != 1 || cs.CloudDevice != 1 {
		t.Errorf("correlate = %s", cs)
	}
	checks := map[string]int64{
		`MATCH (:Host {id: 'h1'})-[:CLOUD_INSTANCE]->(:AWSInstance {id: 'i-web'}) RETURN count(*) AS n`:                                                    1,
		`MATCH (:Device {id: 'db01'})-[:CLOUD_INSTANCE]->(:CloudInstance {id: 'i-db'}) RETURN count(*) AS n`:                                               1,
		`MATCH (:AWSAccount {objectid: '999988887777', external: true})-[:AWSCanAssume]->(:AWSIAMRole) RETURN count(*) AS n`:                               1,
		`MATCH (:AWSIAMUser {username: 'alice'})-[:AWSMemberOf]->(:AWSIAMGroup)-[:AWSAttachedPolicy]->(p:AWSIAMPolicy {admin: true}) RETURN count(*) AS n`: 1,
		`MATCH (:AWSInstance {id: 'i-web'})-[:AWSInstanceRole]->(:AWSIAMRole {rolename: 'web'}) RETURN count(*) AS n`:                                      1,
		`MATCH (:AWSAccount {objectid: '123456789012'})-[:AWSContains]->(x) RETURN count(x) AS n`:                                                          18,
	}
	for q, want := range checks {
		if n := count(q); n != want {
			t.Errorf("%s = %d, want %d", q, n, want)
		}
	}

	// Next snapshot: eu-west-1 failed, i-db not listed, vendor-audit role gone.
	// The instance stays (its region was not read); the role and the stub go.
	instances := doc["instances"].([]any)
	doc["instances"] = instances[:1]
	iam := doc["iam"].(map[string]any)
	roles := iam["roles"].([]any)
	iam["roles"] = []any{roles[0], roles[2], roles[3]}
	doc["errors"] = []any{"ec2:DescribeInstances eu-west-1: RequestLimitExceeded: slow down"}
	write()
	if _, err := Ingest(ctx, dir, s); err != nil {
		t.Fatal(err)
	}
	if n := count(`MATCH (i:AWSInstance {id: 'i-db'}) RETURN count(i) AS n`); n != 1 {
		t.Errorf("instance of a failed region swept: %d", n)
	}
	if n := count(`MATCH (r:AWSIAMRole {rolename: 'vendor-audit'}) RETURN count(r) AS n`); n != 0 {
		t.Errorf("removed role kept: %d", n)
	}
	if n := count(`MATCH (a:AWSAccount {external: true}) RETURN count(a) AS n`); n != 0 {
		t.Errorf("unused stub kept: %d", n)
	}
	// And once the region reads again, the instance goes.
	delete(doc, "errors")
	write()
	if _, err := Ingest(ctx, dir, s); err != nil {
		t.Fatal(err)
	}
	if n := count(`MATCH (i:AWSInstance {id: 'i-db'}) RETURN count(i) AS n`); n != 0 {
		t.Errorf("removed instance kept: %d", n)
	}
	if _, err := correlate.Run(ctx, s); err != nil {
		t.Fatal(err)
	}
	if n := count(`MATCH ()-[r:CLOUD_INSTANCE]->() RETURN count(r) AS n`); n != 1 {
		t.Errorf("cloud links after removal = %d", n)
	}
}
