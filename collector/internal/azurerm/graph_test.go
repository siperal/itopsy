// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurerm

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/azure"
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
	query(`CREATE (:Host {id: 'h1'})-[:HAS_IP]->(:IPAddress {address: '20.31.0.10'}),
	              (:Device {id: 'db01', hostname: 'db01', ips: ['10.20.2.4']})`)

	// The snapshot, in the tenant of the Entra test data, with two of its principals.
	raw, err := os.ReadFile("testdata/prod.json")
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "6c4a1f2e-0000-4000-8000-000000000001"
	text := strings.NewReplacer("6c12b0b0-b2cc-4a73-8252-3b5a5ec4e3d1", tenant,
		"a1b2c3d4-0000-4000-8000-000000000005", "aaaa0001-0000-4000-8000-000000000001", // ALICE, synced
		"a1b2c3d4-0000-4000-8000-000000000002", "spsp0001-0000-4000-8000-000000000001", // Deploy Bot
	).Replace(string(raw))
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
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
	entraDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(entraDir, azure.Folder), 0o700)
	hound, _ := os.ReadFile("../azure/testdata/azurehound.json")
	_ = os.WriteFile(filepath.Join(entraDir, azure.Folder, "azurehound.json"), hound, 0o600)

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

	// Resources before Entra ID: principals are stubs.
	st := ingest()
	if st.Subscriptions != 1 || st.VMs != 3 || st.Exposed != 1 || st.Storage != 2 || st.KeyVaults != 1 || st.Assignments != 7 || st.Unresolved != 0 {
		t.Errorf("stats = %s", st)
	}
	if n := count(`MATCH (n:AZBase {rm_stub: true}) RETURN count(n) AS n`); n != 6 { // tenant + 5 principals
		t.Errorf("stubs = %d", n)
	}
	if _, err := azure.Ingest(ctx, entraDir, s); err != nil {
		t.Fatal(err)
	}
	ingest()
	if n := count(`MATCH (u:AZUser {name: 'ALICE@CORP.ONMICROSOFT.COM'})-[:AZOwner]->(:AZSubscription {name: 'Production'}) WHERE u.rm_stub IS NULL RETURN count(u) AS n`); n != 1 {
		t.Errorf("synced Alice as Owner: %d", n)
	}
	if n := count(`MATCH (t:AZTenant)-[:AZContains]->(:AZSubscription)-[:AZContains]->(:AZResourceGroup)-[:AZContains]->(:AZVM) RETURN count(DISTINCT t) AS n`); n != 1 {
		t.Errorf("containment: %d", n)
	}
	// Entra ID again: its sweep leaves the tenant's subscriptions alone.
	if _, err := azure.Ingest(ctx, entraDir, s); err != nil {
		t.Fatal(err)
	}
	if n := count(`MATCH (:AZTenant)-[:AZContains]->(:AZSubscription) RETURN count(*) AS n`); n != 1 {
		t.Errorf("tenant → subscription after the Entra sweep: %d", n)
	}
	if n := count(`MATCH (:AZVM {name: 'web01'})-[:AZManagedIdentity]->(sp:AZServicePrincipal)-[:AZContributor]->(:AZSubscription) RETURN count(sp) AS n`); n != 1 {
		t.Errorf("privileged managed identity: %d", n)
	}
	if n := count(`MATCH (:AZBase)-[r:AZOwner|AZContributor|AZUserAccessAdministrator|AZRBACRole]->() RETURN count(r) AS n`); n != 7 {
		t.Errorf("rbac edges = %d (duplicated?)", n)
	}

	cs, err := correlate.Run(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(`MATCH (:Host {id: 'h1'})-[:CLOUD_INSTANCE]->(:AZVM {name: 'web01'}) RETURN count(*) AS n`); n != 1 {
		t.Errorf("host ↔ web01: %d (%s)", n, cs)
	}
	if n := count(`MATCH (:Device {id: 'db01'})-[:CLOUD_INSTANCE]->(:AZVM {name: 'db01'}) RETURN count(*) AS n`); n != 1 {
		t.Errorf("device ↔ db01: %d (%s)", n, cs)
	}

	// A later snapshot: a storage account deleted, the guest's assignment
	// removed, and key vaults not readable this time.
	sub := doc["subscriptions"].([]any)[0].(map[string]any)["id"].(string)
	doc["storageAccounts"] = doc["storageAccounts"].([]any)[1:]
	doc["keyVaults"] = []any{}
	doc["errors"] = []any{"vaults " + sub + ": AuthorizationFailed: denied"}
	var ras []any
	for _, a := range doc["roleAssignments"].([]any) {
		if !strings.HasSuffix(a.(map[string]any)["id"].(string), "/r2") {
			ras = append(ras, a)
		}
	}
	doc["roleAssignments"] = ras
	write()
	ingest()
	if n := count(`MATCH (n:AZStorageAccount) RETURN count(n) AS n`); n != 1 {
		t.Errorf("storage accounts after the sweep = %d", n)
	}
	if n := count(`MATCH (:AZResourceGroup)-[:AZContains]->(k:AZKeyVault) RETURN count(k) AS n`); n != 1 {
		t.Errorf("key vault of a failed part removed: %d", n)
	}
	if n := count(`MATCH ()-[r:AZContributor]->(:AZSubscription) RETURN count(r) AS n`); n != 1 { // only the managed identity
		t.Errorf("contributors after the sweep = %d", n)
	}
}
