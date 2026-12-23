// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package azure ingests Entra ID (Azure AD) data collected by AzureHound
// (https://github.com/SpecterOps/AzureHound): `azurehound list az-ad -o file.json`.
//
// File format: {"data": [{"kind": "AZUser", "data": {...}}, ...], "meta": {"type": "azure", ...}}.
// Each data item is a Microsoft Graph object with tenantId/tenantName added,
// or a wrapper (group members, owners, role assignments).
//
// Graph model (BloodHound CE names, so its Entra queries work unchanged)
//
//	(:AZBase:AZTenant|AZUser|AZGroup|AZDevice|AZServicePrincipal|AZApp|AZRole {objectid, name, tenantid, ...})
//	(:AZTenant)-[:AZContains]->(:AZBase)
//	(member)-[:AZMemberOf]->(:AZGroup)
//	(owner)-[:AZOwns]->(:AZGroup|AZDevice|AZApp|AZServicePrincipal)
//	(principal)-[:AZHasRole {directoryscopeid}]->(:AZRole)      role objectid: <role definition id>@<tenant id>
//	(:AZApp)-[:AZRunsAs]->(:AZServicePrincipal)                 same appid
//
// Links to Active Directory (synced users, hybrid-joined devices) are made
// by package correlate, which runs on every ingestion.
//
// AzureHound lists a whole tenant at a time, so objects and relationships
// of the kinds present in a file that are no longer listed are removed.
package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Folder holds the AzureHound files of one ingestion (azure/*.json).
const Folder = "azure"

const batch = 500

// Item is one element of the "data" array.
type Item struct {
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data"`
}

// Read streams the items of an AzureHound file to fn, without loading the
// whole file (large tenants produce hundreds of megabytes).
func Read(r io.Reader, fn func(Item) error) (int, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return 0, errors.New("azurehound: not a JSON object")
	}
	n, sawData := 0, false
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return n, fmt.Errorf("azurehound: %w", err)
		}
		key, _ := t.(string)
		if key != "data" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return n, fmt.Errorf("azurehound: %w", err)
			}
			continue
		}
		sawData = true
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return n, errors.New(`azurehound: "data" is not an array`)
		}
		for dec.More() {
			var it Item
			if err := dec.Decode(&it); err != nil {
				return n, fmt.Errorf("azurehound: item %d: %w", n, err)
			}
			n++
			if err := fn(it); err != nil {
				return n, err
			}
		}
		if _, err := dec.Token(); err != nil {
			return n, fmt.Errorf("azurehound: %w", err)
		}
	}
	if !sawData {
		return 0, errors.New(`azurehound: no "data" array (expected the output of azurehound list)`)
	}
	return n, nil
}

// Check reads a file the way Ingest does, without writing anything: for
// validating uploads.
func Check(r io.Reader) error {
	_, err := Read(r, func(it Item) error {
		if !strings.HasPrefix(it.Kind, "AZ") {
			return fmt.Errorf("azurehound: unexpected kind %q", it.Kind)
		}
		return nil
	})
	return err
}

// ---------------------------------------------------------------------------
// Mapping

// node is one AZBase node to upsert.
type node struct {
	label string
	props map[string]any
}

type edge struct {
	kind     string
	from, to string // objectids
	toApp    bool   // "to" may be an application's appId (AZAppOwner)
	props    map[string]any
}

// collector accumulates the nodes and edges of one ingestion.
type collector struct {
	nodes   map[string]node // by objectid
	edges   []edge
	tenants map[string]bool
	kinds   map[string]bool // AzureHound kinds seen
	skipped map[string]int  // kinds not ingested (Azure resources: later)
}

func newCollector() *collector {
	return &collector{nodes: map[string]node{}, tenants: map[string]bool{}, kinds: map[string]bool{}, skipped: map[string]int{}}
}

func up(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

// graph is the subset of Microsoft Graph fields Itopsy keeps, across the
// object types (a missing field decodes to its zero value).
type graph struct {
	ID                           string   `json:"id"`
	Type                         string   `json:"@odata.type"`
	DisplayName                  string   `json:"displayName"`
	TenantID                     string   `json:"tenantId"`
	TenantName                   string   `json:"tenantName"`
	UserPrincipalName            string   `json:"userPrincipalName"`
	Mail                         string   `json:"mail"`
	UserType                     string   `json:"userType"`
	AccountEnabled               *bool    `json:"accountEnabled"`
	OnPremisesSyncEnabled        *bool    `json:"onPremisesSyncEnabled"`
	OnPremisesSecurityIdentifier string   `json:"onPremisesSecurityIdentifier"`
	OnPremisesSamAccountName     string   `json:"onPremisesSamAccountName"`
	CreatedDateTime              string   `json:"createdDateTime"`
	SecurityEnabled              *bool    `json:"securityEnabled"`
	IsAssignableToRole           *bool    `json:"isAssignableToRole"`
	GroupTypes                   []string `json:"groupTypes"`
	DeviceID                     string   `json:"deviceId"`
	OperatingSystem              string   `json:"operatingSystem"`
	OperatingSystemVersion       string   `json:"operatingSystemVersion"`
	TrustType                    string   `json:"trustType"`
	IsCompliant                  *bool    `json:"isCompliant"`
	IsManaged                    *bool    `json:"isManaged"`
	AppID                        string   `json:"appId"`
	ServicePrincipalType         string   `json:"servicePrincipalType"`
	AppOwnerOrganizationID       string   `json:"appOwnerOrganizationId"`
	SignInAudience               string   `json:"signInAudience"`
	Description                  string   `json:"description"`
	IsBuiltIn                    *bool    `json:"isBuiltIn"`
	TemplateID                   string   `json:"templateId"`
	DefaultDomain                string   `json:"defaultDomain"`
	Collected                    *bool    `json:"collected"`
}

// base properties shared by every Entra object.
func (c *collector) base(g graph, label, name string) map[string]any {
	p := map[string]any{
		"objectid":    up(g.ID),
		"name":        name,
		"displayname": g.DisplayName,
		"tenantid":    up(g.TenantID),
	}
	if g.TenantName != "" {
		p["tenantname"] = up(g.TenantName)
	}
	if g.CreatedDateTime != "" {
		p["whencreated"] = g.CreatedDateTime
	}
	if g.TenantID != "" {
		c.tenants[up(g.TenantID)] = true
	}
	return p
}

func setBool(p map[string]any, k string, v *bool) {
	if v != nil {
		p[k] = *v
	}
}

func setStr(p map[string]any, k, v string) {
	if v != "" {
		p[k] = v
	}
}

// at names an object "NAME@TENANT", as BloodHound does.
func at(name, tenant string) string {
	if tenant == "" {
		return up(name)
	}
	return up(name) + "@" + up(tenant)
}

func (c *collector) add(label string, p map[string]any) {
	id, _ := p["objectid"].(string)
	if id == "" {
		return
	}
	c.nodes[id] = node{label: label, props: p}
	if t, _ := p["tenantid"].(string); t != "" && label != "AZTenant" {
		c.edges = append(c.edges, edge{kind: "AZContains", from: t, to: id})
	}
}

type ownerList struct {
	Owners []struct {
		Owner json.RawMessage `json:"owner"`
	} `json:"owners"`
	Owner              json.RawMessage `json:"owner"`
	GroupID            string          `json:"groupId"`
	DeviceID           string          `json:"deviceId"`
	AppID              string          `json:"appId"`
	ServicePrincipalID string          `json:"servicePrincipalId"`
}

func (c *collector) item(it Item) error {
	c.kinds[it.Kind] = true
	switch it.Kind {
	case "AZTenant":
		var g graph
		if err := json.Unmarshal(it.Data, &g); err != nil {
			return err
		}
		tid := up(g.TenantID)
		if tid == "" {
			tid = up(g.ID)
		}
		if tid == "" {
			return nil
		}
		g.ID, g.TenantID = tid, tid
		p := c.base(g, "AZTenant", up(firstNonEmpty(g.DefaultDomain, g.DisplayName, tid)))
		setBool(p, "collected", g.Collected)
		c.add("AZTenant", p)
	case "AZUser":
		var g graph
		if err := json.Unmarshal(it.Data, &g); err != nil {
			return err
		}
		p := c.base(g, "AZUser", up(firstNonEmpty(g.UserPrincipalName, g.DisplayName, g.ID)))
		setStr(p, "userprincipalname", g.UserPrincipalName)
		setStr(p, "mail", g.Mail)
		setStr(p, "usertype", g.UserType)
		setBool(p, "enabled", g.AccountEnabled)
		setBool(p, "onpremisessyncenabled", g.OnPremisesSyncEnabled)
		setStr(p, "onpremisessecurityidentifier", up(g.OnPremisesSecurityIdentifier))
		setStr(p, "onpremisessamaccountname", g.OnPremisesSamAccountName)
		c.add("AZUser", p)
	case "AZGroup":
		var g graph
		if err := json.Unmarshal(it.Data, &g); err != nil {
			return err
		}
		p := c.base(g, "AZGroup", at(firstNonEmpty(g.DisplayName, g.ID), g.TenantName))
		setBool(p, "securityenabled", g.SecurityEnabled)
		setBool(p, "isassignabletorole", g.IsAssignableToRole)
		setBool(p, "onpremisessyncenabled", g.OnPremisesSyncEnabled)
		setStr(p, "onpremisessecurityidentifier", up(g.OnPremisesSecurityIdentifier))
		if len(g.GroupTypes) > 0 {
			p["grouptypes"] = g.GroupTypes
		}
		c.add("AZGroup", p)
	case "AZDevice":
		var g graph
		if err := json.Unmarshal(it.Data, &g); err != nil {
			return err
		}
		p := c.base(g, "AZDevice", up(firstNonEmpty(g.DisplayName, g.ID)))
		setStr(p, "deviceid", up(g.DeviceID))
		setStr(p, "operatingsystem", up(g.OperatingSystem))
		setStr(p, "operatingsystemversion", g.OperatingSystemVersion)
		setStr(p, "trusttype", g.TrustType)
		setBool(p, "enabled", g.AccountEnabled)
		setBool(p, "iscompliant", g.IsCompliant)
		setBool(p, "ismanaged", g.IsManaged)
		setBool(p, "onpremisessyncenabled", g.OnPremisesSyncEnabled)
		c.add("AZDevice", p)
	case "AZServicePrincipal":
		var g graph
		if err := json.Unmarshal(it.Data, &g); err != nil {
			return err
		}
		p := c.base(g, "AZServicePrincipal", at(firstNonEmpty(g.DisplayName, g.ID), g.TenantName))
		setStr(p, "appid", up(g.AppID))
		setStr(p, "serviceprincipaltype", g.ServicePrincipalType)
		setStr(p, "appownerorganizationid", up(g.AppOwnerOrganizationID))
		setBool(p, "enabled", g.AccountEnabled)
		c.add("AZServicePrincipal", p)
	case "AZApp":
		var g graph
		if err := json.Unmarshal(it.Data, &g); err != nil {
			return err
		}
		p := c.base(g, "AZApp", at(firstNonEmpty(g.DisplayName, g.ID), g.TenantName))
		setStr(p, "appid", up(g.AppID))
		setStr(p, "signinaudience", g.SignInAudience)
		c.add("AZApp", p)
	case "AZRole":
		var g graph
		if err := json.Unmarshal(it.Data, &g); err != nil {
			return err
		}
		if g.ID == "" || g.TenantID == "" {
			return nil
		}
		p := c.base(g, "AZRole", at(firstNonEmpty(g.DisplayName, g.ID), g.TenantName))
		p["objectid"] = up(g.ID) + "@" + up(g.TenantID)
		setStr(p, "templateid", up(g.TemplateID))
		setStr(p, "description", g.Description)
		setBool(p, "isbuiltin", g.IsBuiltIn)
		c.add("AZRole", p)
	case "AZGroupMember":
		var w struct {
			Members []struct {
				Member json.RawMessage `json:"member"`
			} `json:"members"`
			Member  json.RawMessage `json:"member"`
			GroupID string          `json:"groupId"`
		}
		if err := json.Unmarshal(it.Data, &w); err != nil {
			return err
		}
		raws := []json.RawMessage{w.Member}
		for _, m := range w.Members {
			raws = append(raws, m.Member)
		}
		for _, raw := range raws {
			if id := rawID(raw); id != "" && w.GroupID != "" {
				c.edges = append(c.edges, edge{kind: "AZMemberOf", from: id, to: up(w.GroupID)})
			}
		}
	case "AZGroupOwner", "AZDeviceOwner", "AZAppOwner", "AZServicePrincipalOwner":
		var w ownerList
		if err := json.Unmarshal(it.Data, &w); err != nil {
			return err
		}
		target := up(firstNonEmpty(w.GroupID, w.DeviceID, w.AppID, w.ServicePrincipalID))
		raws := []json.RawMessage{w.Owner}
		for _, o := range w.Owners {
			raws = append(raws, o.Owner)
		}
		for _, raw := range raws {
			if id := rawID(raw); id != "" && target != "" {
				c.edges = append(c.edges, edge{kind: "AZOwns", from: id, to: target, toApp: it.Kind == "AZAppOwner"})
			}
		}
	case "AZRoleAssignment":
		var w struct {
			RoleDefinitionID string `json:"roleDefinitionId"`
			TenantID         string `json:"tenantId"`
			RoleAssignments  []struct {
				RoleDefinitionID string `json:"roleDefinitionId"`
				PrincipalID      string `json:"principalId"`
				DirectoryScopeID string `json:"directoryScopeId"`
			} `json:"roleAssignments"`
		}
		if err := json.Unmarshal(it.Data, &w); err != nil {
			return err
		}
		for _, a := range w.RoleAssignments {
			role := firstNonEmpty(a.RoleDefinitionID, w.RoleDefinitionID)
			if a.PrincipalID == "" || role == "" || w.TenantID == "" {
				continue
			}
			scope := firstNonEmpty(a.DirectoryScopeID, "/")
			c.edges = append(c.edges, edge{kind: "AZHasRole", from: up(a.PrincipalID), to: up(role) + "@" + up(w.TenantID),
				props: map[string]any{"directoryscopeid": up(scope)}})
		}
	default:
		c.skipped[it.Kind]++
	}
	return nil
}

func rawID(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var o struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return ""
	}
	return up(o.ID)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Graph

var indexStatements = []string{
	"CREATE INDEX ON :AZBase(objectid)",
	"CREATE INDEX ON :AZApp(appid)",
	"CREATE INDEX ON :AZServicePrincipal(appid)",
}

func nodesQuery(label string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MERGE (n:AZBase {objectid: row.objectid})
SET n += row, n:%s, n.seen_at = $now, n.rm_stub = null`, label)
}

// Edges match their endpoints among the nodes written; an endpoint that
// was not collected (e.g. a member in another tenant) is skipped.
func edgesQuery(kind string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MATCH (a:AZBase {objectid: row.from})
OPTIONAL MATCH (b1:AZBase {objectid: row.to})
OPTIONAL MATCH (b2:AZApp {appid: CASE WHEN row.app THEN row.to ELSE '' END})
WITH a, row, coalesce(b1, b2) AS b
WHERE b IS NOT NULL
MERGE (a)-[r:%s]->(b)
SET r += row.props, r.seen_at = $now
RETURN count(r) AS n`, kind)
}

const runsAsQuery = `
MATCH (app:AZApp) WHERE app.appid IS NOT NULL AND app.tenantid IN $tenants
MATCH (sp:AZServicePrincipal {appid: app.appid})
MERGE (app)-[r:AZRunsAs]->(sp)
SET r.seen_at = $now`

// Objects of the kinds this file listed, and relationships of the types it
// wrote, that this run did not see.
const sweepNodesQuery = `
MATCH (n:AZBase) WHERE n.tenantid IN $tenants AND any(l IN labels(n) WHERE l IN $labels) AND n.seen_at <> $now
DETACH DELETE n`

// Only relationships into Entra objects: the tenant's AZContains to Azure
// subscriptions belongs to package azurerm.
const sweepEdgesQuery = `
MATCH (a:AZBase)-[r]->(b:AZBase)
WHERE type(r) IN $types AND a.tenantid IN $tenants AND r.seen_at <> $now
  AND any(l IN labels(b) WHERE l IN ['AZTenant', 'AZUser', 'AZGroup', 'AZDevice', 'AZServicePrincipal', 'AZApp', 'AZRole'])
DELETE r`

// Stats is what one ingestion did.
type Stats struct {
	Items, Nodes, Edges, Unresolved int
	Tenants                         int
	Skipped                         map[string]int
}

func (s Stats) String() string {
	out := fmt.Sprintf("tenants=%d objects=%d relationships=%d", s.Tenants, s.Nodes, s.Edges)
	if s.Unresolved > 0 {
		out += fmt.Sprintf(" unresolved=%d", s.Unresolved)
	}
	if n := len(s.Skipped); n > 0 {
		kinds := make([]string, 0, n)
		for k := range s.Skipped {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		out += " not-ingested=" + strings.Join(kinds, ",")
	}
	return out
}

// sweepKinds maps an AzureHound kind to the node label it lists.
var sweepKinds = map[string]string{
	"AZTenant": "AZTenant", "AZUser": "AZUser", "AZGroup": "AZGroup", "AZDevice": "AZDevice",
	"AZServicePrincipal": "AZServicePrincipal", "AZApp": "AZApp", "AZRole": "AZRole",
}

// edgeKinds maps an AzureHound kind to the relationship type it lists.
var edgeKinds = map[string]string{
	"AZGroupMember": "AZMemberOf", "AZGroupOwner": "AZOwns", "AZDeviceOwner": "AZOwns",
	"AZAppOwner": "AZOwns", "AZServicePrincipalOwner": "AZOwns", "AZRoleAssignment": "AZHasRole",
}

// Ingest loads dir/azure/*.json.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext) (Stats, error) {
	st := Stats{}
	if session == nil {
		return st, errors.New("azure: graph db session required")
	}
	files, err := filepath.Glob(filepath.Join(dir, Folder, "*.json"))
	if err != nil {
		return st, err
	}
	if len(files) == 0 {
		return st, os.ErrNotExist
	}
	sort.Strings(files)
	c := newCollector()
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return st, err
		}
		n, err := Read(fh, c.item)
		fh.Close()
		if err != nil {
			return st, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		st.Items += n
	}
	st.Tenants, st.Skipped = len(c.tenants), c.skipped
	for _, q := range indexStatements {
		// Auto-commit: Memgraph refuses DDL inside an explicit transaction.
		if res, err := session.Run(ctx, q, nil); err == nil {
			_, _ = res.Consume(ctx)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	tenants := make([]string, 0, len(c.tenants))
	for t := range c.tenants {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)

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

	// Nodes, by label.
	byLabel := map[string][]any{}
	for _, n := range c.nodes {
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
				return st, fmt.Errorf("azure %s: %w", l, err)
			}
		}
		st.Nodes += len(rows)
	}

	// Relationships, by type.
	byKind := map[string][]any{}
	for _, e := range c.edges {
		props := e.props
		if props == nil {
			props = map[string]any{}
		}
		byKind[e.kind] = append(byKind[e.kind], map[string]any{"from": e.from, "to": e.to, "app": e.toApp, "props": props})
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
				return st, fmt.Errorf("azure %s: %w", k, err)
			}
			written += n
		}
		st.Edges += int(written)
		st.Unresolved += len(rows) - int(written)
	}
	if c.kinds["AZApp"] || c.kinds["AZServicePrincipal"] {
		if _, err := write(runsAsQuery, map[string]any{"tenants": tenants, "now": now}); err != nil {
			return st, err
		}
	}

	// Sweep what this run listed but did not see.
	var sweepLabels []string
	for k := range c.kinds {
		if l, ok := sweepKinds[k]; ok {
			sweepLabels = append(sweepLabels, l)
		}
	}
	types := map[string]bool{"AZContains": len(sweepLabels) > 0}
	for k := range c.kinds {
		if t, ok := edgeKinds[k]; ok {
			types[t] = true
		}
	}
	if c.kinds["AZApp"] || c.kinds["AZServicePrincipal"] {
		types["AZRunsAs"] = true
	}
	var sweepTypes []string
	for t, ok := range types {
		if ok {
			sweepTypes = append(sweepTypes, t)
		}
	}
	if len(tenants) > 0 && len(sweepLabels) > 0 {
		if _, err := write(sweepNodesQuery, map[string]any{"tenants": tenants, "labels": sweepLabels, "now": now}); err != nil {
			return st, err
		}
	}
	if len(tenants) > 0 && len(sweepTypes) > 0 {
		if _, err := write(sweepEdgesQuery, map[string]any{"tenants": tenants, "types": sweepTypes, "now": now}); err != nil {
			return st, err
		}
	}
	slog.Info("entra id ingested", "stats", st.String())
	return st, nil
}
