// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package azurerm ingests Itopsy Azure resource snapshots (azurerm/*.json,
// written by package azurecollect) into the graph, next to the Entra ID
// objects of package azure.
//
// Graph model. Every node has the AZBase label (as the Entra objects do,
// BloodHound CE names), objectid (the ARM resource id in upper case), name,
// tenantid and, below the tenant, subscriptionid:
//
//	(:AZBase:AZSubscription {state}), (:AZBase:AZResourceGroup)
//	(:AZBase:AZVM:CloudInstance {state, powerstate, ips, private_ips, public_ips, open_ports, internet_exposed})
//	(:AZBase:AZNetworkSecurityGroup {open_ports}), (:AZBase:AZVirtualNetwork), (:AZBase:AZSubnet)
//	(:AZBase:AZStorageAccount {blob_public_access, public_network, https_only, min_tls, ...})
//	(:AZBase:AZKeyVault {rbac, soft_delete, purge_protection, public_network})
//	(:AZBase:AZManagementGroup)                                   a role assignment scope
//
//	(:AZTenant)-[:AZContains]->(:AZSubscription)-[:AZContains]->(:AZResourceGroup)-[:AZContains]->(resource)
//	(principal)-[:AZOwner|AZContributor|AZUserAccessAdministrator|AZVMContributor|
//	             AZKeyVaultContributor|AZVMAdminLogin|AZRBACRole {role, roleid, custom}]->(scope)
//	(:AZVM)-[:AZManagedIdentity]->(:AZServicePrincipal)
//	(:AZVM|AZSubnet)-[:AZHasNetworkSecurityGroup]->(:AZNetworkSecurityGroup)
//	(:AZVM)-[:AZInSubnet]->(:AZSubnet)-[:AZInVirtualNetwork]->(:AZVirtualNetwork)
//
// A principal of a role assignment that Entra ID collection has not written
// is created as a stub (rm_stub), labelled by its principal type; the Entra
// ingestion fills it in. Objects of a subscription that a snapshot no longer
// lists are removed, except in the parts it could not read.
//
// Links to scanned hosts and agent devices are made by package correlate
// (CloudInstance, as for AWS).
package azurerm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/netports"
)

// Folder holds the snapshots of one ingestion (azurerm/*.json). The
// AzureHound (Entra ID) files are in azure/.
const Folder = "azurerm"

const batch = 500

// Built-in role definition GUIDs (the same in every tenant).
const (
	RoleOwner               = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	RoleContributor         = "b24988ac-6180-42a0-ab88-20f7382dd24c"
	RoleUserAccessAdmin     = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
	RoleRBACAdmin           = "f58310d9-a9f6-439a-9e8d-f62e7b41a168"
	RoleVMContributor       = "9980e02c-c2be-4d73-94e8-173b1dc7cf3c"
	RoleVMAdminLogin        = "1c0163c0-47e6-4577-8991-ea5c82e286e4"
	RoleKeyVaultContributor = "f25e0fa2-a7c8-4377-a976-54943a77a395"
	RoleKeyVaultAdmin       = "00482a5a-887f-4fb3-b363-3b7fe8e74483"
)

var builtinEdges = map[string]string{
	RoleOwner: "AZOwner", RoleContributor: "AZContributor", RoleUserAccessAdmin: "AZUserAccessAdministrator",
	RoleRBACAdmin: "AZUserAccessAdministrator", RoleVMContributor: "AZVMContributor", RoleVMAdminLogin: "AZVMAdminLogin",
	RoleKeyVaultContributor: "AZKeyVaultContributor", RoleKeyVaultAdmin: "AZKeyVaultContributor",
}

// RBACEdges are the relationship types role assignments become.
var RBACEdges = []string{"AZOwner", "AZContributor", "AZUserAccessAdministrator", "AZVMContributor", "AZKeyVaultContributor", "AZVMAdminLogin", "AZRBACRole"}

// roleEdge is the relationship type of a role: built-in roles by GUID;
// custom roles by what they allow.
func roleEdge(d RoleDefinition) string {
	if e, ok := builtinEdges[strings.ToLower(d.ID)]; ok {
		return e
	}
	if !d.Custom {
		return "AZRBACRole"
	}
	denied := func(prefix string) bool {
		for _, n := range d.NotActions {
			if n == "*" || strings.HasPrefix(strings.ToLower(n), strings.ToLower(prefix)) {
				return true
			}
		}
		return false
	}
	all, assign := false, false
	for _, a := range d.Actions {
		switch strings.ToLower(a) {
		case "*":
			all = true
		case "microsoft.authorization/*", "microsoft.authorization/roleassignments/*", "microsoft.authorization/roleassignments/write":
			assign = true
		}
	}
	switch {
	case all && !denied("Microsoft.Authorization"):
		return "AZOwner"
	case all:
		return "AZContributor"
	case assign && !denied("Microsoft.Authorization"):
		return "AZUserAccessAdministrator"
	}
	return "AZRBACRole"
}

var principalLabels = map[string]string{
	"user": "AZUser", "group": "AZGroup", "foreigngroup": "AZGroup", "serviceprincipal": "AZServicePrincipal",
}

type node struct {
	label string
	props map[string]any
}

type edge struct {
	kind, from, to string
	props          map[string]any
}

type graph struct {
	tenant string
	nodes  map[string]node
	edges  []edge
	stubs  map[string]string // principal objectid → label
	mgmt   []string          // management group objectids
}

func up(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

func (g *graph) add(label, id, name, sub string, p map[string]any) string {
	id = up(id)
	p["objectid"], p["name"], p["tenantid"] = id, name, g.tenant
	if sub != "" {
		p["subscriptionid"] = up(sub)
	}
	g.nodes[id] = node{label: label, props: p}
	return id
}

func (g *graph) link(kind, from, to string, props map[string]any) {
	if from == "" || to == "" {
		return
	}
	g.edges = append(g.edges, edge{kind: kind, from: up(from), to: up(to), props: props})
}

// subscriptionOf and groupOf read the scope out of an ARM id.
func subscriptionOf(id string) string {
	parts := strings.Split(id, "/")
	if len(parts) > 2 && strings.EqualFold(parts[1], "subscriptions") {
		return parts[2]
	}
	return ""
}

func groupOf(id string) string {
	parts := strings.Split(id, "/")
	if len(parts) > 4 && strings.EqualFold(parts[3], "resourceGroups") {
		return strings.Join(parts[:5], "/")
	}
	return ""
}

func subscriptionID(sub string) string { return "/SUBSCRIPTIONS/" + up(sub) }

func optBool(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

// contained adds a resource under its resource group.
func (g *graph) contained(label string, r Resource, p map[string]any) string {
	sub := subscriptionOf(r.ID)
	p["location"] = r.Location
	p["resourcegroup"] = ""
	if rg := groupOf(r.ID); rg != "" {
		p["resourcegroup"] = rg[strings.LastIndex(rg, "/")+1:]
	}
	id := g.add(label, r.ID, r.Name, sub, p)
	g.link("AZContains", groupOf(r.ID), id, nil)
	return id
}

func build(s *Snapshot) *graph {
	g := &graph{tenant: up(s.TenantID), nodes: map[string]node{}, stubs: map[string]string{}}
	for _, sub := range s.Subscriptions {
		id := g.add("AZSubscription", subscriptionID(sub.ID), sub.Name, sub.ID, map[string]any{"state": sub.State, "collected": s.Collected})
		g.link("AZContains", g.tenant, id, nil)
	}
	for _, rg := range s.ResourceGroups {
		sub := subscriptionOf(rg.ID)
		id := g.add("AZResourceGroup", rg.ID, rg.Name, sub, map[string]any{"location": rg.Location})
		g.link("AZContains", subscriptionID(sub), id, nil)
	}

	nsgs := map[string]NSG{}
	for _, n := range s.NSGs {
		nsgs[up(n.ID)] = n
		g.contained("AZNetworkSecurityGroup", n.Resource, map[string]any{"open_ports": openPorts(n).Strings(), "rules": len(n.Rules)})
	}
	subnets := map[string]Subnet{}
	for _, v := range s.VNets {
		vid := g.contained("AZVirtualNetwork", v.Resource, map[string]any{"address_space": v.AddressSpace})
		for _, sn := range v.Subnets {
			subnets[up(sn.ID)] = sn
			id := g.add("AZSubnet", sn.ID, v.Name+"/"+sn.Name, subscriptionOf(sn.ID), map[string]any{"prefix": sn.Prefix})
			g.link("AZInVirtualNetwork", id, vid, nil)
			g.link("AZHasNetworkSecurityGroup", id, sn.NSG, nil)
		}
	}
	pips := map[string]PublicIP{}
	for _, p := range s.PublicIPs {
		pips[up(p.ID)] = p
	}
	nics := map[string]NIC{}
	for _, n := range s.NICs {
		nics[up(n.ID)] = n
	}

	for _, vm := range s.VMs {
		var private, public []string
		exposed := netports.Set{}
		for _, nid := range vm.NICs {
			nic, ok := nics[up(nid)]
			if !ok {
				continue
			}
			for _, ipc := range nic.IPConfigs {
				if ipc.PrivateIP != "" {
					private = append(private, ipc.PrivateIP)
				}
				var inPath []NSG
				if n, ok := nsgs[up(nic.NSG)]; ok {
					inPath = append(inPath, n)
				}
				if sn, ok := subnets[up(ipc.Subnet)]; ok {
					if n, ok := nsgs[up(sn.NSG)]; ok {
						inPath = append(inPath, n)
					}
				}
				if pip, ok := pips[up(ipc.PublicIP)]; ok && pip.Address != "" {
					public = append(public, pip.Address)
					exposed = netports.Union(exposed, exposure(inPath, !strings.EqualFold(pip.SKU, "Standard")))
				}
			}
		}
		state := strings.ToLower(vm.PowerState)
		if state == "" {
			state = "unknown"
		}
		ports := exposed.Strings()
		id := g.contained("AZVM", vm.Resource, map[string]any{
			"id": vm.ID, "state": state, "powerstate": vm.PowerState, "size": vm.Size, "os": vm.OSType,
			"private_ips": private, "public_ips": public, "ips": append(slices.Clone(private), public...),
			"open_ports": ports, "internet_exposed": len(ports) > 0,
			"identity": vm.Identity != nil,
		})
		for _, nid := range vm.NICs {
			nic, ok := nics[up(nid)]
			if !ok {
				continue
			}
			g.link("AZHasNetworkSecurityGroup", id, nic.NSG, map[string]any{"via": "nic"})
			for _, ipc := range nic.IPConfigs {
				g.link("AZInSubnet", id, ipc.Subnet, nil)
			}
		}
		if vm.Identity != nil {
			for i, p := range append([]string{vm.Identity.SystemAssigned}, vm.Identity.UserAssigned...) {
				if p == "" {
					continue
				}
				g.stubs[up(p)] = "AZServicePrincipal"
				g.link("AZManagedIdentity", id, p, map[string]any{"system_assigned": i == 0})
			}
		}
	}

	for _, a := range s.StorageAccounts {
		g.contained("AZStorageAccount", a.Resource, map[string]any{
			"blob_public_access": optBool(a.AllowBlobPublicAccess), "public_network": a.PublicNetworkAccess,
			"default_action": a.DefaultAction, "https_only": optBool(a.HTTPSOnly), "min_tls": a.MinTLS,
			"shared_key": optBool(a.SharedKeyAccess),
		})
	}
	for _, v := range s.KeyVaults {
		g.contained("AZKeyVault", v.Resource, map[string]any{
			"rbac": v.RBAC, "soft_delete": optBool(v.SoftDelete), "purge_protection": optBool(v.PurgeProtection),
			"public_network": v.PublicNetworkAccess, "default_action": v.DefaultAction,
		})
	}

	roles := map[string]RoleDefinition{}
	for _, d := range s.RoleDefinitions {
		roles[strings.ToLower(d.ID)] = d
	}
	mgmt := map[string]bool{}
	for _, a := range s.RoleAssignments {
		if a.PrincipalID == "" {
			continue
		}
		d, ok := roles[strings.ToLower(a.RoleID)]
		if !ok {
			d = RoleDefinition{ID: a.RoleID}
		}
		scope := up(a.Scope)
		switch {
		case scope == "/" || scope == "":
			scope = g.tenant
		case strings.HasPrefix(scope, "/PROVIDERS/MICROSOFT.MANAGEMENT/MANAGEMENTGROUPS/"):
			if !mgmt[scope] {
				mgmt[scope] = true
				g.mgmt = append(g.mgmt, scope)
			}
		}
		if l, ok := principalLabels[strings.ToLower(a.PrincipalType)]; ok {
			g.stubs[up(a.PrincipalID)] = l
		} else if _, seen := g.stubs[up(a.PrincipalID)]; !seen {
			g.stubs[up(a.PrincipalID)] = ""
		}
		g.link(roleEdge(d), a.PrincipalID, scope, map[string]any{
			"role": d.Name, "roleid": strings.ToLower(a.RoleID), "custom": d.Custom,
			"scope": a.Scope, "assignment": a.ID, "subscriptionid": up(subscriptionOf(a.Scope)),
		})
	}
	sort.Strings(g.mgmt)
	return g
}

// failures says, per subscription, which parts could not be read.
func failures(s *Snapshot) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, e := range s.Errors {
		head, _, _ := strings.Cut(e, ":")
		f := strings.Fields(head)
		if len(f) != 2 {
			continue
		}
		what, sub := strings.TrimSuffix(f[0], "(status)"), up(f[1])
		if out[sub] == nil {
			out[sub] = map[string]bool{}
		}
		out[sub][what] = true
	}
	return out
}

// parts maps a list call to the labels and relationship types it decides.
var parts = map[string]struct{ labels, types []string }{
	"resourceGroups":        {[]string{"AZResourceGroup"}, nil},
	"virtualMachines":       {[]string{"AZVM"}, []string{"AZManagedIdentity"}},
	"networkInterfaces":     {nil, []string{"AZInSubnet", "AZHasNetworkSecurityGroup"}},
	"networkSecurityGroups": {[]string{"AZNetworkSecurityGroup"}, nil},
	"virtualNetworks":       {[]string{"AZVirtualNetwork", "AZSubnet"}, []string{"AZInVirtualNetwork"}},
	"storageAccounts":       {[]string{"AZStorageAccount"}, nil},
	"vaults":                {[]string{"AZKeyVault"}, nil},
	"roleAssignments":       {nil, RBACEdges},
	"roleDefinitions":       {nil, RBACEdges},
}

var indexStatements = []string{
	"CREATE INDEX ON :AZBase(objectid)",
	"CREATE INDEX ON :AZBase(subscriptionid)",
}

func nodesQuery(label string) string {
	extra := ""
	if label == "AZVM" {
		extra = ":CloudInstance"
	}
	return fmt.Sprintf(`
UNWIND $rows AS row
MERGE (n:AZBase {objectid: row.objectid})
SET n:%s%s, n += row, n.seen_at = $now`, label, extra)
}

// The tenant and management groups are scope nodes: created when missing,
// never overwriting what Entra ID collection wrote.
const tenantQuery = `
MERGE (t:AZBase {objectid: $tenant})
ON CREATE SET t:AZTenant, t.name = $tenant, t.tenantid = $tenant, t.rm_stub = true`

const mgmtQuery = `
UNWIND $ids AS id
MERGE (m:AZBase {objectid: id})
ON CREATE SET m:AZManagementGroup, m.name = split(id, '/')[-1], m.tenantid = $tenant
SET m.seen_at = $now`

// Principals Entra ID collection has not written (yet).
func stubQuery(label string) string {
	set := ""
	if label != "" {
		set = ", n:" + label
	}
	return fmt.Sprintf(`
UNWIND $ids AS id
MERGE (n:AZBase {objectid: id})
ON CREATE SET n.name = id, n.rm_stub = true%s`, set)
}

func edgesQuery(kind string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MATCH (a:AZBase {objectid: row.from})
MATCH (b:AZBase {objectid: row.to})
MERGE (a)-[r:%s]->(b)
SET r += row.props, r.seen_at = $now
RETURN count(r) AS n`, kind)
}

const sweepNodesQuery = `
MATCH (n:AZBase)
WHERE n.subscriptionid = $sub AND n.seen_at <> $now AND any(l IN labels(n) WHERE l IN $labels)
DETACH DELETE n`

// Relationships into the subscription's objects (and, for AZContains, the
// subscription itself), unless either end is in a part that failed.
const sweepEdgesQuery = `
MATCH (a:AZBase)-[r]->(b:AZBase)
WHERE b.subscriptionid = $sub AND type(r) IN $types AND r.seen_at <> $now
  AND NOT any(l IN labels(a) + labels(b) WHERE l IN $keep)
DELETE r`

// Role assignments at a management group or the tenant root.
const sweepTenantScopeQuery = `
MATCH (:AZBase)-[r]->(b:AZBase)
WHERE (b:AZManagementGroup OR b:AZTenant) AND b.tenantid = $tenant AND type(r) IN $types AND r.seen_at <> $now
DELETE r`

const sweepStubsQuery = `
MATCH (n:AZBase) WHERE (n.rm_stub = true OR n:AZManagementGroup) AND NOT (n)--()
DELETE n`

// Stats is what one ingestion did.
type Stats struct {
	Tenants, Subscriptions, Nodes, Edges, Unresolved int
	VMs, Exposed, Storage, KeyVaults, Assignments    int
	CollectErrors                                    int
}

func (s Stats) String() string {
	out := fmt.Sprintf("subscriptions=%d objects=%d relationships=%d vms=%d exposed=%d storage=%d keyvaults=%d assignments=%d",
		s.Subscriptions, s.Nodes, s.Edges, s.VMs, s.Exposed, s.Storage, s.KeyVaults, s.Assignments)
	if s.Unresolved > 0 {
		out += fmt.Sprintf(" unresolved=%d", s.Unresolved)
	}
	if s.CollectErrors > 0 {
		out += fmt.Sprintf(" collect-errors=%d", s.CollectErrors)
	}
	return out
}

// Ingest loads dir/azurerm/*.json.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext) (Stats, error) {
	st := Stats{}
	if session == nil {
		return st, errors.New("azurerm: graph db session required")
	}
	files, err := filepath.Glob(filepath.Join(dir, Folder, "*.json"))
	if err != nil {
		return st, err
	}
	if len(files) == 0 {
		return st, os.ErrNotExist
	}
	sort.Strings(files)
	for _, q := range indexStatements {
		// Auto-commit: Memgraph refuses DDL inside an explicit transaction.
		if res, err := session.Run(ctx, q, nil); err == nil {
			_, _ = res.Consume(ctx)
		}
	}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return st, err
		}
		s, err := Parse(fh)
		fh.Close()
		if err != nil {
			return st, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		if err := ingestOne(ctx, session, s, &st); err != nil {
			return st, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
	}
	slog.Info("azure resources ingested", "stats", st.String())
	return st, nil
}

func ingestOne(ctx context.Context, session neo4j.SessionWithContext, s *Snapshot, st *Stats) error {
	g := build(s)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	write := func(q string, params map[string]any) (int64, error) {
		res, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
			r, err := tx.Run(ctx, q, params)
			if err != nil {
				return nil, err
			}
			recs, err := r.Collect(ctx)
			if err != nil || len(recs) == 0 {
				return int64(0), err
			}
			n, _ := recs[0].Get("n")
			return n, nil
		})
		if err != nil {
			return 0, err
		}
		n, _ := res.(int64)
		return n, nil
	}

	if _, err := write(tenantQuery, map[string]any{"tenant": g.tenant}); err != nil {
		return err
	}
	if len(g.mgmt) > 0 {
		if _, err := write(mgmtQuery, map[string]any{"ids": g.mgmt, "tenant": g.tenant, "now": now}); err != nil {
			return err
		}
	}
	byLabel := map[string][]any{}
	for _, n := range g.nodes {
		byLabel[n.label] = append(byLabel[n.label], n.props)
	}
	labels := make([]string, 0, len(byLabel))
	for l := range byLabel {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for _, l := range labels {
		rows := byLabel[l]
		for i := 0; i < len(rows); i += batch {
			if _, err := write(nodesQuery(l), map[string]any{"rows": rows[i:min(i+batch, len(rows))], "now": now}); err != nil {
				return fmt.Errorf("azurerm %s: %w", l, err)
			}
		}
		st.Nodes += len(rows)
	}
	stubs := map[string][]string{}
	for id, l := range g.stubs {
		if _, own := g.nodes[id]; !own {
			stubs[l] = append(stubs[l], id)
		}
	}
	for l, ids := range stubs {
		sort.Strings(ids)
		if _, err := write(stubQuery(l), map[string]any{"ids": ids}); err != nil {
			return err
		}
	}

	byKind := map[string][]any{}
	for _, e := range g.edges {
		props := e.props
		if props == nil {
			props = map[string]any{}
		}
		byKind[e.kind] = append(byKind[e.kind], map[string]any{"from": e.from, "to": e.to, "props": props})
	}
	kinds := make([]string, 0, len(byKind))
	for k := range byKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		rows := byKind[k]
		var written int64
		for i := 0; i < len(rows); i += batch {
			n, err := write(edgesQuery(k), map[string]any{"rows": rows[i:min(i+batch, len(rows))], "now": now})
			if err != nil {
				return fmt.Errorf("azurerm %s: %w", k, err)
			}
			written += n
		}
		st.Edges += int(written)
		st.Unresolved += len(rows) - int(written)
	}

	// Sweep each subscription, minus the parts that failed.
	failed := failures(s)
	rbacOK := true
	for _, sub := range s.Subscriptions {
		f := failed[up(sub.ID)]
		var labels, keep []string
		types := []string{"AZContains"}
		for what, p := range parts {
			if f[what] {
				keep = append(keep, p.labels...)
				continue
			}
			labels = append(labels, p.labels...)
		}
		// A relationship type is swept only when no part listing it failed.
		skip := map[string]bool{}
		for what, p := range parts {
			for _, t := range p.types {
				if f[what] {
					skip[t] = true
				} else if !slices.Contains(types, t) {
					types = append(types, t)
				}
			}
		}
		types = slices.DeleteFunc(types, func(t string) bool { return skip[t] })
		if f["roleAssignments"] || f["roleDefinitions"] {
			rbacOK = false
		}
		if keep == nil {
			keep = []string{}
		}
		params := map[string]any{"sub": up(sub.ID), "now": now, "labels": labels, "types": types, "keep": keep}
		if _, err := write(sweepNodesQuery, params); err != nil {
			return err
		}
		if _, err := write(sweepEdgesQuery, params); err != nil {
			return err
		}
	}
	if rbacOK {
		if _, err := write(sweepTenantScopeQuery, map[string]any{"tenant": g.tenant, "types": RBACEdges, "now": now}); err != nil {
			return err
		}
	}
	if _, err := write(sweepStubsQuery, nil); err != nil {
		return err
	}

	st.Tenants++
	st.Subscriptions += len(s.Subscriptions)
	st.CollectErrors += len(s.Errors)
	st.Assignments += len(s.RoleAssignments)
	for _, n := range g.nodes {
		switch n.label {
		case "AZVM":
			st.VMs++
			if n.props["internet_exposed"] == true {
				st.Exposed++
			}
		case "AZStorageAccount":
			st.Storage++
		case "AZKeyVault":
			st.KeyVaults++
		}
	}
	return nil
}
