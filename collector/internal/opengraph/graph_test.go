// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package opengraph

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
	query := func(q string) []*neo4j.Record {
		t.Helper()
		res, err := neo4j.ExecuteQuery(ctx, drv, q, nil, neo4j.EagerResultTransformer)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return res.Records
	}
	if n, _ := query(`MATCH (n) RETURN count(n) AS n`)[0].Get("n"); n != int64(0) {
		t.Fatalf("the test database holds %v nodes; use an empty one", n)
	}
	t.Cleanup(func() { query(`MATCH (n) DETACH DELETE n`) })

	// An AD user and group, as the ad source writes them.
	query(`CREATE (:Base:User {objectid: 'S-1-5-21-1-1104', name: 'ALICE@CORP.LOCAL', email: 'alice@corp.local'}),
	              (:Base:Group {objectid: 'S-1-5-21-1-512', name: 'DOMAIN ADMINS@CORP.LOCAL'})`)

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, Folder), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, doc string) {
		if err := os.WriteFile(filepath.Join(dir, Folder, name), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("1.json", `{"metadata": {"source_kind": "GitHub"}, "graph": {"nodes": [
	  {"id": "gh-user-1", "kinds": ["GH_User"], "properties": {"login": "alice", "name": "alice", "email": "alice@corp.local", "admin": true}},
	  {"id": "gh-org-1", "kinds": ["GH_Organization", "User"], "properties": {"name": "Corp", "nested": {"x": 1}}},
	  {"id": "", "kinds": ["GH_User"]}
	], "edges": [
	  {"kind": "GH_MemberOf", "start": {"value": "gh-user-1"}, "end": {"value": "gh-org-1", "kind": "GH_Organization"}},
	  {"kind": "GH_MapsTo", "start": {"value": "gh-user-1"}, "end": {"match_by": "property", "property_matchers": [{"key": "email", "operator": "equals", "value": "alice@corp.local"}], "kind": "User"}},
	  {"kind": "GH_OwnedBy", "start": {"value": "gh-repo-1"}, "end": {"match_by": "name", "value": "domain admins@corp.local"}},
	  {"kind": "GH_Admin", "start": {"value": "gh-user-1"}, "end": {"value": "S-1-5-21-1-512"}},
	  {"kind": "MemberOf", "start": {"value": "gh-user-1"}, "end": {"value": "S-1-5-21-1-512"}},
	  {"kind": "GH_MemberOf", "start": {"value": "gh-user-1"}, "end": {"value": "gh-org-1", "kind": "GH_Repository"}},
	  {"kind": "GH_MemberOf", "start": {"value": "nobody"}, "end": {"value": "gh-org-1"}}
	]}}`)
	// A second file: its node is referenced by an edge in the first.
	write("2.json", `{"graph": {"nodes": [{"id": "gh-repo-1", "kinds": ["GH_Repository"], "properties": {"name": "corp/app"}}], "edges": []}}`)

	s := drv.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer s.Close(ctx)
	st, err := Ingest(ctx, dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if st.Nodes != 3 || st.SkippedNodes != 1 || st.Edges != 4 || st.SkippedEdges != 1 || st.Unresolved != 2 {
		t.Errorf("stats = %s skippedNodes=%d skippedEdges=%d warnings=%v", st, st.SkippedNodes, st.SkippedEdges, st.Warnings)
	}

	// Labels: kinds and source kind; "User" collides with AD and stays a property.
	recs := query(`MATCH (n:OpenGraph {og_id: 'gh-org-1'}) RETURN labels(n) AS l, n.og_kinds AS k, n.og_source AS s, n.nested IS NULL AS dropped`)
	l, _ := recs[0].Get("l")
	k, _ := recs[0].Get("k")
	src, _ := recs[0].Get("s")
	dropped, _ := recs[0].Get("dropped")
	if len(l.([]any)) != 3 || len(k.([]any)) != 2 || src != "GitHub" || dropped != true {
		t.Errorf("org node: labels=%v kinds=%v source=%v nestedDropped=%v", l, k, src, dropped)
	}
	if n, _ := query(`MATCH (n:User) RETURN count(n) AS n`)[0].Get("n"); n != int64(1) {
		t.Errorf("imported data passes for AD users: %v", n)
	}
	// Edges: to OpenGraph nodes, to AD objects by property, name and objectid.
	edges := query(`MATCH (a)-[r]->(b) RETURN type(r) + ' ' + coalesce(a.og_id, a.objectid) + ' ' + coalesce(b.og_id, b.objectid) AS e ORDER BY e`)
	var got []string
	for _, r := range edges {
		e, _ := r.Get("e")
		got = append(got, e.(string))
	}
	want := []string{
		"GH_Admin gh-user-1 S-1-5-21-1-512",
		"GH_MapsTo gh-user-1 S-1-5-21-1-1104",
		"GH_MemberOf gh-user-1 gh-org-1",
		"GH_OwnedBy gh-repo-1 S-1-5-21-1-512",
	}
	if len(got) != len(want) {
		t.Fatalf("edges = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("edge %d = %q, want %q", i, got[i], want[i])
		}
	}

	// Re-import: updates in place, nothing duplicated.
	if _, err := Ingest(ctx, dir, s); err != nil {
		t.Fatal(err)
	}
	if n, _ := query(`MATCH (n:OpenGraph) RETURN count(n) AS n`)[0].Get("n"); n != int64(3) {
		t.Errorf("nodes after re-import: %v", n)
	}
	if n, _ := query(`MATCH ()-[r]->() RETURN count(r) AS n`)[0].Get("n"); n != int64(4) {
		t.Errorf("edges after re-import: %v", n)
	}
}
