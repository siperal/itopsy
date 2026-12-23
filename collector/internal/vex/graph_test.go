// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package vex

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// TestGraph runs against a disposable Memgraph: ITOPSY_TEST_GRAPHDB_URI=bolt://127.0.0.1:17687.
// Like the ingest tests, it refuses a database that already holds data, and
// empties it afterwards.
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
	s := drv.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer s.Close(ctx)
	exec := func(q string) {
		t.Helper()
		if _, err := neo4j.ExecuteQuery(ctx, drv, q, nil, neo4j.EagerResultTransformer); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	res, err := neo4j.ExecuteQuery(ctx, drv, `MATCH (n) RETURN count(n) AS n`, nil, neo4j.EagerResultTransformer)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.Records[0].Get("n"); n != int64(0) {
		t.Fatalf("the test database holds %v nodes; use an empty one", n)
	}
	t.Cleanup(func() { exec(`MATCH (n) DETACH DELETE n`) })
	exec(`CREATE (a:Component {id: 'pkg:deb/debian/openssl@3.0.11?arch=amd64'}), (b:Component {id: 'pkg:deb/debian/openssl@3.0.9?arch=amd64'}),
	             (c:Component {id: 'pkg:npm/lodash@4.17.20'}),
	             (v1:Vulnerability {id: 'GHSA-aaaa', aliases: ['CVE-2026-1111']}), (v2:Vulnerability {id: 'CVE-2026-2222', aliases: []}),
	             (a)-[:HAS_VULNERABILITY]->(v1), (b)-[:HAS_VULNERABILITY]->(v1), (c)-[:HAS_VULNERABILITY]->(v2), (a)-[:HAS_VULNERABILITY]->(v2)`)

	status := func() map[string]any {
		res, err := neo4j.ExecuteQuery(ctx, drv, `MATCH (c:Component)-[e:HAS_VULNERABILITY]->(v) RETURN c.id + ' ' + v.id AS k, e.vex_status AS s`, nil, neo4j.EagerResultTransformer)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]any{}
		for _, r := range res.Records {
			k, _ := r.Get("k")
			v, _ := r.Get("s")
			out[k.(string)] = v
		}
		return out
	}

	dir := t.TempDir()
	write := func(doc string) {
		if err := os.WriteFile(filepath.Join(dir, INPUT), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"@context": "https://openvex.dev/ns/v0.2.0", "author": "a", "statements": [
	  {"vulnerability": {"name": "CVE-2026-1111"}, "products": [{"@id": "pkg:deb/debian/openssl@3.0.11"}], "status": "not_affected", "timestamp": "2026-01-01T00:00:00Z"},
	  {"vulnerability": {"name": "CVE-2026-2222"}, "products": [{"@id": "pkg:npm/lodash"}], "status": "fixed", "timestamp": "2026-01-01T00:00:00Z"},
	  {"vulnerability": {"name": "CVE-2026-2222"}, "products": [{"@id": "pkg:npm/lodash@4.17.20"}], "status": "under_investigation", "timestamp": "2026-01-01T00:00:00Z"}
	]}`)
	stored, applied, err := Ingest(ctx, dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if stored != 3 || applied != 2 {
		t.Errorf("stored=%d applied=%d", stored, applied)
	}
	got := status()
	want := map[string]any{
		"pkg:deb/debian/openssl@3.0.11?arch=amd64 GHSA-aaaa":     "not_affected",        // by alias, qualifiers ignored
		"pkg:deb/debian/openssl@3.0.9?arch=amd64 GHSA-aaaa":      nil,                   // other version
		"pkg:npm/lodash@4.17.20 CVE-2026-2222":                   "under_investigation", // versioned beats versionless
		"pkg:deb/debian/openssl@3.0.11?arch=amd64 CVE-2026-2222": nil,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s = %v, want %v", k, got[k], w)
		}
	}

	// A newer statement replaces the old one; an older one does not.
	write(`{"@context": "https://openvex.dev/ns/v0.2.0", "statements": [
	  {"vulnerability": {"name": "CVE-2026-1111"}, "products": [{"@id": "pkg:deb/debian/openssl@3.0.11"}], "status": "affected", "timestamp": "2026-02-01T00:00:00Z"},
	  {"vulnerability": {"name": "CVE-2026-2222"}, "products": [{"@id": "pkg:npm/lodash@4.17.20"}], "status": "not_affected", "timestamp": "2025-01-01T00:00:00Z"}
	]}`)
	if _, _, err := Ingest(ctx, dir, s); err != nil {
		t.Fatal(err)
	}
	got = status()
	if got["pkg:deb/debian/openssl@3.0.11?arch=amd64 GHSA-aaaa"] != "affected" || got["pkg:npm/lodash@4.17.20 CVE-2026-2222"] != "under_investigation" {
		t.Errorf("after update: %v", got)
	}
	// Without vex.json, existing statements still apply to new matches.
	os.Remove(filepath.Join(dir, INPUT))
	exec(`MATCH (c:Component {id: 'pkg:npm/lodash@4.17.20'}) CREATE (d:Component {id: 'pkg:npm/lodash@4.17.21'})-[:HAS_VULNERABILITY]->(:Vulnerability {id: 'X'}) WITH d MATCH (v {id: 'CVE-2026-2222'}) CREATE (d)-[:HAS_VULNERABILITY]->(v)`)
	if _, _, err := Ingest(ctx, dir, s); err != nil {
		t.Fatal(err)
	}
	if got = status(); got["pkg:npm/lodash@4.17.21 CVE-2026-2222"] != "fixed" {
		t.Errorf("new match: %v", got)
	}
}
