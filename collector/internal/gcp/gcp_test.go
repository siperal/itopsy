// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package gcp

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func load(t *testing.T) *Snapshot {
	t.Helper()
	f, err := os.Open("testdata/prod.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParse(t *testing.T) {
	for _, bad := range []string{`{"format":"other","version":1}`, `{"format":"itopsy-gcp","version":1,"projects":[]}`,
		`{"format":"itopsy-gcp","version":1,"projects":[{"id":"Bad_Id"}]}`,
		`{"format":"itopsy-gcp","version":1,"projects":[{"id":"good-project"}],"policies":[{"resource":"projects/../x"}]}`} {
		if _, err := Parse(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestBuild(t *testing.T) {
	g := build(load(t))
	web := g.nodes["projects/prod-app-1/zones/europe-west1-b/instances/web-1"].props
	// SSH (default rule), HTTP(S) by tag; telnet denied by the lower number; the internal rule is not from the internet.
	if !slices.Equal(web["open_ports"].([]string), []string{"tcp/22", "tcp/80", "tcp/443"}) || web["internet_exposed"] != true {
		t.Errorf("web-1 ports = %v", web["open_ports"])
	}
	if web["identity_privileged"] != true || web["default_sa"] != true || web["state"] != "running" || web["os_login"] != false {
		t.Errorf("web-1 = %v", web)
	}
	db := g.nodes["projects/prod-app-1/zones/europe-west1-b/instances/db-1"].props
	if db["internet_exposed"] != false || db["identity_privileged"] != true { // deploy holds Editor on the folder
		t.Errorf("db-1 = %v", db)
	}
	if b := g.nodes["projects/data-lake-2/zones/us-central1-a/instances/batch-1"].props; b["identity_privileged"] != false || b["state"] != "terminated" {
		t.Errorf("batch-1 = %v", b)
	}
	def := g.nodes["serviceAccount:111-compute@developer.gserviceaccount.com"].props
	if def["default"] != true || def["user_keys"] != 1 || def["privileged"] != true {
		t.Errorf("default sa = %v", def)
	}
	if etl := g.nodes["serviceAccount:etl@data-lake-2.iam.gserviceaccount.com"].props; etl["privileged"] != false {
		t.Errorf("etl = %v", etl)
	}
	if b := g.nodes["buckets/lake-raw"].props; b["public"] != true {
		t.Errorf("lake-raw = %v", b)
	}
	if b := g.nodes["buckets/lake-secret"].props; b["public"] != nil {
		t.Errorf("lake-secret = %v (unknown, not private)", b)
	}

	edges := map[string]string{}
	for _, e := range g.edges {
		edges[e.from+">"+e.to] += e.kind + " "
	}
	for want, kind := range map[string]string{
		"user:contractor@gmail.com>projects/prod-app-1":                                                                     "GCPOwner",
		"group:cloud-admins@example.com>organizations/9":                                                                    "GCPIAMAdmin",
		"user:dev@example.com>projects/prod-app-1":                                                                          "GCPCanImpersonate",
		"group:devs@example.com>serviceAccount:etl@data-lake-2.iam.gserviceaccount.com":                                     "GCPCanImpersonate",
		"allAuthenticatedUsers>projects/prod-app-1":                                                                         "GCPRole",
		"projects/prod-app-1/zones/europe-west1-b/instances/web-1>serviceAccount:111-compute@developer.gserviceaccount.com": "GCPRunsAs",
		"projects/prod-app-1/global/firewalls/allow-http>projects/prod-app-1/zones/europe-west1-b/instances/web-1":          "GCPAppliesTo",
		"organizations/9>folders/22":                                                                                        "GCPContains",
		"folders/22>projects/prod-app-1":                                                                                    "GCPContains",
		"organizations/9>projects/data-lake-2":                                                                              "GCPContains",
	} {
		if !strings.Contains(edges[want], kind+" ") {
			t.Errorf("%s: got %q, want %s", want, edges[want], kind)
		}
	}
	if strings.Contains(edges["projects/prod-app-1/global/firewalls/allow-http>projects/prod-app-1/zones/europe-west1-b/instances/db-1"], "GCPAppliesTo") {
		t.Error("a tagged rule applies to an untagged instance")
	}
	if _, ok := g.stubs["user:contractor@gmail.com"]; !ok || g.stubs["user:contractor@gmail.com"].props["domain"] != "gmail.com" {
		t.Errorf("stubs = %v", g.stubs)
	}
	for id := range g.stubs {
		if strings.HasPrefix(id, "deleted") {
			t.Errorf("deleted member kept: %s", id)
		}
	}
}
