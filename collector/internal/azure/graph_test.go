// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azure

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
	if n, _ := query(`MATCH (n) RETURN count(n) AS n`)[0].Get("n"); n != int64(0) {
		t.Fatalf("the test database holds %v nodes; use an empty one", n)
	}
	t.Cleanup(func() { query(`MATCH (n) DETACH DELETE n`) })
	query(`CREATE (:Base:User {objectid: 'S-1-5-21-1-1104', name: 'ALICE@CORP.LOCAL'}),
	              (:Base:Computer {objectid: 'S-1-5-21-1-2001', name: 'WS01.CORP.LOCAL'})`)

	raw, err := os.ReadFile("testdata/azurehound.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, Folder), 0o700)
	write := func(doc string) {
		if err := os.WriteFile(filepath.Join(dir, Folder, "azurehound.json"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(string(raw))
	s := drv.NewSession(ctx, neo4j.SessionConfig{AccessMode: neo4j.AccessModeWrite})
	defer s.Close(ctx)
	st, err := Ingest(ctx, dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if st.Nodes != 8 || st.Unresolved != 1 || st.Tenants != 1 {
		t.Errorf("stats = %s", st)
	}
	cs, err := correlate.Run(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if cs.EntraUser != 1 || cs.EntraDevice != 1 {
		t.Errorf("correlate = %s", cs)
	}
	rels := func() string {
		var out []string
		for _, r := range query(`MATCH (a)-[r]->(b) WHERE type(r) <> 'AZContains' RETURN type(r) + ' ' + a.name + ' -> ' + b.name AS e`) {
			e, _ := r.Get("e")
			out = append(out, e.(string))
		}
		sort.Strings(out)
		return strings.Join(out, "\n")
	}
	want := strings.Join([]string{
		"AZHasRole CLOUD ADMINS@CORP -> GLOBAL ADMINISTRATOR@CORP",
		"AZHasRole DEPLOY BOT@CORP -> GLOBAL ADMINISTRATOR@CORP",
		"AZMemberOf ALICE@CORP.ONMICROSOFT.COM -> CLOUD ADMINS@CORP",
		"AZOwns BOB_EXT#EXT#@CORP.ONMICROSOFT.COM -> DEPLOY BOT@CORP",
		"AZRunsAs DEPLOY BOT@CORP -> DEPLOY BOT@CORP",
		"ENTRA_DEVICE WS01.CORP.LOCAL -> WS01",
		"SyncedToADUser ALICE@CORP.ONMICROSOFT.COM -> ALICE@CORP.LOCAL",
		"SyncedToEntraUser ALICE@CORP.LOCAL -> ALICE@CORP.ONMICROSOFT.COM",
	}, "\n")
	if got := rels(); got != want {
		t.Errorf("relationships:\n%s\nwant:\n%s", got, want)
	}
	if n, _ := query(`MATCH (:AZTenant)-[:AZContains]->(x) RETURN count(x) AS n`)[0].Get("n"); n != int64(7) {
		t.Errorf("AZContains = %v", n)
	}

	// A later export without the guest and without the role assignments:
	// the guest goes, and so do its ownership and the role edges.
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, `"GUEST"`) || strings.Contains(line, `"AZAppOwner"`) {
			continue
		}
		kept = append(kept, line)
	}
	write(strings.Join(kept, "\n"))
	if _, err := Ingest(ctx, dir, s); err != nil {
		t.Fatal(err)
	}
	if n, _ := query(`MATCH (u:AZUser) RETURN count(u) AS n`)[0].Get("n"); n != int64(1) {
		t.Errorf("users after sweep = %v", n)
	}
	if n, _ := query(`MATCH ()-[r:AZOwns]->() RETURN count(r) AS n`)[0].Get("n"); n != int64(0) {
		t.Errorf("ownership after sweep = %v", n)
	}
	if n, _ := query(`MATCH ()-[r:AZHasRole]->() RETURN count(r) AS n`)[0].Get("n"); n != int64(2) {
		t.Errorf("role assignments kept = %v", n)
	}
}
