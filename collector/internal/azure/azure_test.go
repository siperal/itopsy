// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azure

import (
	"os"
	"strings"
	"testing"
)

func TestReadAndMap(t *testing.T) {
	f, err := os.Open("testdata/azurehound.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c := newCollector()
	n, err := Read(f, c.item)
	if err != nil {
		t.Fatal(err)
	}
	if n != 12 || len(c.nodes) != 8 || len(c.tenants) != 1 || c.skipped["AZVM"] != 1 {
		t.Fatalf("items=%d nodes=%d tenants=%v skipped=%v", n, len(c.nodes), c.tenants, c.skipped)
	}
	alice := c.nodes["AAAA0001-0000-4000-8000-000000000001"].props
	if alice["name"] != "ALICE@CORP.ONMICROSOFT.COM" || alice["onpremisessecurityidentifier"] != "S-1-5-21-1-1104" || alice["onpremisessyncenabled"] != true {
		t.Errorf("alice = %v", alice)
	}
	role := c.nodes["62E90394-69F5-4237-9190-012177145E10@6C4A1F2E-0000-4000-8000-000000000001"]
	if role.label != "AZRole" || role.props["name"] != "GLOBAL ADMINISTRATOR@CORP" {
		t.Errorf("role = %+v", role)
	}
	var kinds []string
	for _, e := range c.edges {
		if e.kind != "AZContains" {
			kinds = append(kinds, e.kind+" "+e.from[:4]+"->"+e.to[:4])
		}
	}
	got := strings.Join(kinds, ", ")
	want := "AZMemberOf AAAA->GGGG, AZOwns AAAA->C11E, AZHasRole SPSP->62E9, AZHasRole GGGG->62E9, AZHasRole FFFF->62E9"
	if got != want {
		t.Errorf("edges:\n got  %s\n want %s", got, want)
	}
}

func TestReadRejects(t *testing.T) {
	for _, doc := range []string{`[]`, `{"meta": {}}`, `{"data": {}}`, `not json`, `{"data": [{"kind": 5}]}`} {
		if err := Check(strings.NewReader(doc)); err == nil {
			t.Errorf("accepted %s", doc)
		}
	}
	if err := Check(strings.NewReader(`{"data": [{"kind": "Foo", "data": {}}]}`)); err == nil {
		t.Error("accepted a non-AzureHound kind")
	}
	if err := Check(strings.NewReader(`{"meta": {"count": 0}, "data": []}`)); err != nil {
		t.Errorf("empty export refused: %v", err)
	}
}
