// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package azurerm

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
	for _, bad := range []string{`{"format":"other","version":1}`, `{"format":"itopsy-azure","version":9,"tenantId":"x"}`,
		`{"format":"itopsy-azure","version":1,"tenantId":"nope"}`,
		`{"format":"itopsy-azure","version":1,"tenantId":"6c12b0b0-b2cc-4a73-8252-3b5a5ec4e3d1","subscriptions":[{"id":"x"}]}`} {
		if _, err := Parse(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestBuild(t *testing.T) {
	g := build(load(t))
	vm := func(name string) map[string]any {
		for _, n := range g.nodes {
			if n.label == "AZVM" && n.props["name"] == name {
				return n.props
			}
		}
		t.Fatalf("no vm %s", name)
		return nil
	}
	web := vm("web01")
	if !slices.Equal(web["open_ports"].([]string), []string{"tcp/22", "tcp/443"}) || web["internet_exposed"] != true || web["state"] != "running" {
		t.Errorf("web01 = %v", web)
	}
	if !slices.Equal(web["ips"].([]string), []string{"10.20.1.4", "20.31.0.10"}) || web["resourcegroup"] != "prod-rg" {
		t.Errorf("web01 ips = %v rg = %v", web["ips"], web["resourcegroup"])
	}
	// The data subnet's NSG lets nothing in from the internet, Basic SKU or not.
	if old := vm("old01"); old["internet_exposed"] != false || old["state"] != "deallocated" {
		t.Errorf("old01 = %v", old)
	}
	if db := vm("db01"); len(db["public_ips"].([]string)) != 0 {
		t.Errorf("db01 = %v", db)
	}

	edges := map[string]string{}
	for _, e := range g.edges {
		edges[e.from+">"+e.to] += e.kind + " "
	}
	sub := "/SUBSCRIPTIONS/0B1F6471-1BF0-4DDA-AEC3-111122223333"
	rg := sub + "/RESOURCEGROUPS/PROD-RG"
	for want, kind := range map[string]string{
		"A1B2C3D4-0000-4000-8000-000000000002>" + sub:                                                     "AZOwner",       // built-in Owner
		"A1B2C3D4-0000-4000-8000-000000000003>" + sub:                                                     "AZContributor", // guest
		"A1B2C3D4-0000-4000-8000-000000000004>" + rg:                                                      "AZOwner",       // custom role with "*"
		"A1B2C3D4-0000-4000-8000-000000000005>/PROVIDERS/MICROSOFT.MANAGEMENT/MANAGEMENTGROUPS/CORP-ROOT": "AZUserAccessAdministrator",
		"A1B2C3D4-0000-4000-8000-000000000003>" + rg + "/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/PROD-KV":     "AZRBACRole",
		rg + "/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/WEB01>A1B2C3D4-0000-4000-8000-000000000001":    "AZManagedIdentity",
		"6C12B0B0-B2CC-4A73-8252-3B5A5EC4E3D1>" + sub:                                                     "AZContains",
		sub + ">" + rg: "AZContains",
		rg + "/PROVIDERS/MICROSOFT.NETWORK/VIRTUALNETWORKS/PROD-VNET/SUBNETS/DATA>" + rg + "/PROVIDERS/MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/DATA-NSG": "AZHasNetworkSecurityGroup",
	} {
		if !strings.Contains(edges[want], kind+" ") {
			t.Errorf("%s: got %q, want %s", want, edges[want], kind)
		}
	}
	if g.stubs["A1B2C3D4-0000-4000-8000-000000000004"] != "AZGroup" || g.stubs["A1B2C3D4-0000-4000-8000-000000000001"] != "AZServicePrincipal" {
		t.Errorf("stubs = %v", g.stubs)
	}
}

func TestRoleEdge(t *testing.T) {
	for _, c := range []struct {
		d    RoleDefinition
		want string
	}{
		{RoleDefinition{ID: RoleOwner}, "AZOwner"},
		{RoleDefinition{ID: strings.ToUpper(RoleVMAdminLogin)}, "AZVMAdminLogin"},
		{RoleDefinition{ID: "x", Actions: []string{"*"}}, "AZRBACRole"}, // not custom: unknown built-in
		{RoleDefinition{ID: "x", Custom: true, Actions: []string{"*"}, NotActions: []string{"Microsoft.Authorization/*/Write"}}, "AZContributor"},
		{RoleDefinition{ID: "x", Custom: true, Actions: []string{"*/read", "Microsoft.Authorization/roleAssignments/write"}}, "AZUserAccessAdministrator"},
		{RoleDefinition{ID: "x", Custom: true, Actions: []string{"Microsoft.Compute/*"}}, "AZRBACRole"},
	} {
		if got := roleEdge(c.d); got != c.want {
			t.Errorf("%+v: %s, want %s", c.d, got, c.want)
		}
	}
}

func TestFailures(t *testing.T) {
	f := failures(&Snapshot{Errors: []string{"vaults 0b1f6471-1bf0-4dda-aec3-111122223333: AuthorizationFailed: no", "virtualMachines(status) x: y", "junk"}})
	if !f["0B1F6471-1BF0-4DDA-AEC3-111122223333"]["vaults"] || !f["X"]["virtualMachines"] || len(f) != 2 {
		t.Errorf("failures = %v", f)
	}
}
