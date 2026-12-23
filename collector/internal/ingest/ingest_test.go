// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package ingest

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Integration tests: they need an EMPTY, disposable Memgraph, for example
//
//	podman run --rm -p 127.0.0.1:17687:7687 docker.io/memgraph/memgraph-mage:3.12.0
//	ITOPSY_TEST_GRAPHDB_URI=bolt://127.0.0.1:17687 go test ./internal/ingest
//
// They refuse to run against a database that already holds data.
type testDB struct {
	*testing.T
	driver neo4j.DriverWithContext
}

func openTestDB(t *testing.T) testDB {
	uri := os.Getenv("ITOPSY_TEST_GRAPHDB_URI")
	if uri == "" {
		t.Skip("ITOPSY_TEST_GRAPHDB_URI is not set")
	}
	d, err := neo4j.NewDriverWithContext(uri, neo4j.NoAuth())
	if err != nil {
		t.Fatal(err)
	}
	db := testDB{t, d}
	if n := db.query("MATCH (n) RETURN count(n)")[0][0]; n != int64(0) {
		t.Fatalf("the test database holds %v nodes; use an empty one", n)
	}
	t.Cleanup(func() {
		db.query("MATCH (n) DETACH DELETE n")
		_ = d.Close(context.Background())
	})
	return db
}

func (db testDB) query(q string) [][]any {
	db.Helper()
	ctx := context.Background()
	s := db.driver.NewSession(ctx, neo4j.SessionConfig{})
	defer s.Close(ctx)
	res, err := s.Run(ctx, q, nil)
	if err != nil {
		db.Fatal(err)
	}
	recs, err := res.Collect(ctx)
	if err != nil {
		db.Fatal(err)
	}
	out := make([][]any, len(recs))
	for i, r := range recs {
		out[i] = r.Values
	}
	return out
}

func (db testDB) ingest(files map[string]string) Summary {
	db.Helper()
	dir := db.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			db.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			db.Fatal(err)
		}
	}
	sum, err := Dir(context.Background(), db.driver, dir, nil)
	if err != nil {
		db.Fatal(err)
	}
	return sum
}

func bom(version string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
	  {"bom-ref":"lib","type":"library","name":"lib","version":"` + version + `","purl":"pkg:npm/lib@` + version + `"}]}`
}

const (
	vulnerable = `{"matches":[{"vulnerability":{"id":"CVE-1","severity":"High"},
	  "artifact":{"name":"lib","version":"1","purl":"pkg:npm/lib@1"}}]}`
	clean = `{"matches":[]}`
)

// A device that upgrades a package must not clear the finding of another
// device that still runs the old version.
func TestFindingSurvivesUpgradeOnOtherDevice(t *testing.T) {
	db := openTestDB(t)
	const findings = `MATCH (:Device {id: 'A'})-[:HAS_ROOT]->()-[:CONTAINS]->(:Component)-[:HAS_VULNERABILITY]->(v) RETURN v.id`
	a, b := `{"id":"A"}`, `{"id":"B"}`

	db.ingest(map[string]string{"host.json": a, "cyclonedx.json": bom("1"), "grype.json": vulnerable})
	db.ingest(map[string]string{"host.json": b, "cyclonedx.json": bom("1"), "grype.json": vulnerable})
	db.ingest(map[string]string{"host.json": b, "cyclonedx.json": bom("2"), "grype.json": clean})
	if got := db.query(findings); len(got) != 1 {
		t.Fatalf("device A has %d findings after B upgraded, want 1", len(got))
	}
	// The finding is withdrawn: A's own next report removes it.
	db.ingest(map[string]string{"host.json": a, "cyclonedx.json": bom("1"), "grype.json": clean})
	if got := db.query(findings); len(got) != 0 {
		t.Fatalf("device A still has %d findings, want 0", len(got))
	}
}

func TestIndexesAreCreated(t *testing.T) {
	db := openTestDB(t)
	db.ingest(map[string]string{
		"nmap.json":     `[]`,
		"ad/users.json": `{"meta":{"type":"users"},"data":[{"ObjectIdentifier":"S-1","Properties":{"name":"U"}}]}`,
	})
	have := map[any]bool{}
	for _, row := range db.query("SHOW INDEX INFO") {
		have[row[1]] = true
	}
	for _, label := range []string{"Base", "Host", "IPAddress"} {
		if !have[label] {
			t.Errorf("no index on :%s", label)
		}
	}
}

// Errors that only surface when a result is consumed must fail the source.
func TestSPDXWriteErrorIsReported(t *testing.T) {
	db := openTestDB(t)
	db.query("CREATE CONSTRAINT ON (p:Package) ASSERT p.name IS UNIQUE")
	defer db.query("DROP CONSTRAINT ON (p:Package) ASSERT p.name IS UNIQUE")
	sum := db.ingest(map[string]string{
		"host.json": `{"id":"A"}`,
		"spdx.json": `{"SPDXID":"D","packages":[{"SPDXID":"1","name":"same"},{"SPDXID":"2","name":"same"}]}`,
	})
	if !sum.Failed() {
		t.Fatalf("a failed write was reported as success: %+v", sum.Results)
	}
}

// Every agent scans its own 127.0.0.1: those are different machines.
func TestLoopbackHostsStaySeparate(t *testing.T) {
	db := openTestDB(t)
	scan := func(port string) string {
		return `[{"args":"nmap 127.0.0.1","start":10,"scan_info":{"protocol":"tcp","services":"1-1000"},"hosts":[{"end_time":10,
		  "status":{"state":"up"},"addresses":[{"addr":"127.0.0.1","addr_type":"ipv4"}],
		  "ports":[{"id":` + port + `,"protocol":"tcp","state":{"state":"open"}}]}]}]`
	}
	for range 2 { // ingesting again must not add or move anything
		db.ingest(map[string]string{"host.json": `{"id":"A"}`, "nmap.json": scan("22")})
		db.ingest(map[string]string{"host.json": `{"id":"B"}`, "nmap.json": scan("80")})
	}
	got := db.query(`MATCH (ip:IPAddress)<-[:HAS_IP]-(h:Host)-[:ASSIGNED_TO]->(d:Device)
		MATCH (h)-[:EXPOSES]->(s) RETURN d.id, s.port, ip.address ORDER BY d.id`)
	want := [][]any{{"A", int64(22), "127.0.0.1"}, {"B", int64(80), "127.0.0.1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
