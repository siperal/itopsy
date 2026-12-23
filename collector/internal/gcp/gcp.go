// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package gcp ingests Itopsy GCP snapshots (gcp/*.json, written by package
// gcpcollect) into the graph.
//
// Graph model. Every node has the GCPBase label, objectid and name:
//
//	(:GCPBase:GCPOrganization {objectid: "organizations/9", domain})
//	(:GCPBase:GCPFolder {objectid: "folders/22"})
//	(:GCPBase:GCPProject {objectid: "projects/<id>", projectid, number})
//	(:GCPBase:GCPInstance:CloudInstance {state, ips, private_ips, public_ips, open_ports, internet_exposed, ...})
//	(:GCPBase:GCPFirewall), (:GCPBase:GCPBucket {public, public_roles, ...})
//	(:GCPBase:GCPServiceAccount {objectid: "serviceAccount:<email>", privileged, privileged_via, user_keys, ...})
//	(:GCPBase:GCPUser|GCPGroup|GCPDomain|GCPPublic|GCPPrincipal)   IAM members, by member string
//
//	(:GCPOrganization|GCPFolder)-[:GCPContains]->(:GCPFolder|GCPProject)-[:GCPContains]->(resource)
//	(member)-[:GCPOwner|GCPEditor|GCPIAMAdmin|GCPCanImpersonate|GCPRole {role, conditional}]->(organization, folder, project or service account)
//	(:GCPInstance)-[:GCPRunsAs {scopes, cloud_platform}]->(:GCPServiceAccount)
//	(:GCPFirewall)-[:GCPAppliesTo]->(:GCPInstance)
//
// Project-scoped nodes carry projectid. Objects of a project that a snapshot
// no longer lists are removed, except in parts it could not read; members
// left without relationships are removed.
//
// Links to scanned hosts and agent devices are made by package correlate.
package gcp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/internal/netports"
)

// Folder holds the snapshots of one ingestion (gcp/*.json).
const Folder = "gcp"

const batch = 500

// Role relationship types, by role.
var roleEdges = map[string]string{
	"roles/owner":  "GCPOwner",
	"roles/editor": "GCPEditor",

	"roles/resourcemanager.organizationAdmin": "GCPIAMAdmin",
	"roles/resourcemanager.folderAdmin":       "GCPIAMAdmin",
	"roles/resourcemanager.folderIamAdmin":    "GCPIAMAdmin",
	"roles/resourcemanager.projectIamAdmin":   "GCPIAMAdmin",
	"roles/iam.securityAdmin":                 "GCPIAMAdmin",
	"roles/iam.organizationRoleAdmin":         "GCPIAMAdmin",

	"roles/iam.serviceAccountTokenCreator": "GCPCanImpersonate",
	"roles/iam.serviceAccountUser":         "GCPCanImpersonate",
	"roles/iam.serviceAccountKeyAdmin":     "GCPCanImpersonate",
	"roles/iam.workloadIdentityUser":       "GCPCanImpersonate",
	"roles/iam.serviceAccountAdmin":        "GCPCanImpersonate",
}

// RoleEdges are the relationship types IAM bindings become.
var RoleEdges = []string{"GCPOwner", "GCPEditor", "GCPIAMAdmin", "GCPCanImpersonate", "GCPRole"}

// Privileged roles make a member control what the binding is on.
func privileged(edge string) bool {
	return edge == "GCPOwner" || edge == "GCPEditor" || edge == "GCPIAMAdmin"
}

func roleEdge(role string) string {
	if e, ok := roleEdges[role]; ok {
		return e
	}
	return "GCPRole"
}

var (
	defaultCompute = regexp.MustCompile(`^[0-9]+-compute@developer\.gserviceaccount\.com$`)
	defaultAppspot = regexp.MustCompile(`@appspot\.gserviceaccount\.com$`)
)

// member maps an IAM member to its node: objectid, label and name.
func member(m string) (id, label, name string) {
	kind, value, _ := strings.Cut(m, ":")
	switch kind {
	case "user":
		return "user:" + strings.ToLower(value), "GCPUser", strings.ToLower(value)
	case "serviceAccount":
		return "serviceAccount:" + strings.ToLower(value), "GCPServiceAccount", strings.ToLower(value)
	case "group":
		return "group:" + strings.ToLower(value), "GCPGroup", strings.ToLower(value)
	case "domain":
		return "domain:" + strings.ToLower(value), "GCPDomain", strings.ToLower(value)
	case "allUsers", "allAuthenticatedUsers":
		return kind, "GCPPublic", kind
	case "principal", "principalSet":
		return m, "GCPPrincipal", m
	}
	return "", "", "" // deleted:…, projectOwner:… and the like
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
	nodes map[string]node
	edges []edge
	stubs map[string]node // members, created if missing
}

func (g *graph) add(label, id, name string, p map[string]any) string {
	p["objectid"], p["name"] = id, name
	g.nodes[id] = node{label: label, props: p}
	return id
}

func (g *graph) link(kind, from, to string, props map[string]any) {
	if from == "" || to == "" {
		return
	}
	g.edges = append(g.edges, edge{kind: kind, from: from, to: to, props: props})
}

func (g *graph) stub(id, label, name string) {
	if id == "" {
		return
	}
	if _, ok := g.stubs[id]; !ok {
		p := map[string]any{"name": name}
		if label == "GCPUser" || label == "GCPGroup" {
			p["domain"] = name[strings.LastIndex(name, "@")+1:]
		}
		g.stubs[id] = node{label: label, props: p}
	}
}

func projectID(p string) string { return "projects/" + p }

// failures says, per project, which parts could not be read.
func failures(s *Snapshot) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for _, e := range s.Errors {
		head, _, _ := strings.Cut(e, ": ")
		f := strings.Fields(head)
		if len(f) != 2 {
			continue
		}
		if out[f[1]] == nil {
			out[f[1]] = map[string]bool{}
		}
		out[f[1]][f[0]] = true
	}
	return out
}

func build(s *Snapshot) *graph {
	g := &graph{nodes: map[string]node{}, stubs: map[string]node{}}
	failed := failures(s)

	for _, o := range s.Organizations {
		g.add("GCPOrganization", o.Name, orName(o.Domain, o.Name), map[string]any{"domain": o.Domain, "collected": s.Collected})
	}
	for _, f := range s.Folders {
		g.add("GCPFolder", f.Name, orName(f.DisplayName, f.Name), map[string]any{"parent": f.Parent})
		g.link("GCPContains", f.Parent, f.Name, nil)
	}
	for _, p := range s.Projects {
		id := g.add("GCPProject", projectID(p.ID), p.ID, map[string]any{"projectid": p.ID, "number": p.Number, "displayname": p.Name, "state": p.State, "parent": p.Parent, "collected": s.Collected})
		g.link("GCPContains", p.Parent, id, nil)
	}

	// IAM bindings: member → policy holder. Privileged roles of service
	// accounts are kept for their instances.
	saVia := map[string][]string{}
	bind := func(holder string, bindings []Binding) {
		for _, b := range bindings {
			e := roleEdge(b.Role)
			for _, m := range b.Members {
				id, label, name := member(m)
				if id == "" {
					continue
				}
				g.stub(id, label, name)
				g.link(e, id, holder, map[string]any{"role": b.Role, "conditional": b.Conditional})
				if label == "GCPServiceAccount" && privileged(e) && !b.Conditional {
					saVia[id] = append(saVia[id], strings.TrimPrefix(b.Role, "roles/")+" on "+holder)
				}
			}
		}
	}
	for _, p := range s.Policies {
		bind(p.Resource, p.Bindings)
	}

	for _, sa := range s.ServiceAccounts {
		id := "serviceAccount:" + strings.ToLower(sa.Email)
		p := map[string]any{"email": strings.ToLower(sa.Email), "projectid": sa.Project, "displayname": sa.Name, "disabled": sa.Disabled,
			"default": defaultCompute.MatchString(sa.Email) || defaultAppspot.MatchString(sa.Email)}
		if !failed[projectID(sa.Project)]["serviceAccountKeys"] {
			var created []string
			for _, k := range sa.Keys {
				created = append(created, k.Created)
			}
			p["user_keys"], p["key_created"] = len(sa.Keys), created
		}
		g.add("GCPServiceAccount", id, strings.ToLower(sa.Email), p)
		g.link("GCPContains", projectID(sa.Project), id, nil)
		bind(id, sa.Bindings)
	}
	// Every service account named anywhere gets its privilege flags (stubs
	// included: an account of another project may hold roles here).
	setPrivilege := func(id string, p map[string]any) {
		via := saVia[id]
		sort.Strings(via)
		p["privileged"], p["privileged_via"] = len(via) > 0, via
	}
	for id, n := range g.nodes {
		if n.label == "GCPServiceAccount" {
			setPrivilege(id, n.props)
		}
	}

	for _, f := range s.Firewalls {
		var allowed, denied []string
		for _, a := range f.Allowed {
			allowed = append(allowed, protoString(a))
		}
		for _, d := range f.Denied {
			denied = append(denied, protoString(d))
		}
		id := g.add("GCPFirewall", projectID(f.Project)+"/global/firewalls/"+f.Name, f.Name, map[string]any{
			"projectid": f.Project, "network": f.Network, "direction": f.Direction, "priority": f.Priority, "disabled": f.Disabled,
			"allowed": allowed, "denied": denied, "source_ranges": f.SourceRanges, "target_tags": f.TargetTags,
			"target_service_accounts": f.TargetSAs, "from_internet": netports.FromInternet(f.SourceRanges),
		})
		g.link("GCPContains", projectID(f.Project), id, nil)
	}

	for _, in := range s.Instances {
		id := projectID(in.Project) + "/zones/" + in.Zone + "/instances/" + in.Name
		p := map[string]any{
			"id": in.ID, "projectid": in.Project, "zone": in.Zone, "state": strings.ToLower(in.Status), "machinetype": in.MachineType,
			"private_ips": in.InternalIPs, "public_ips": in.ExternalIPs, "ips": append(slices.Clone(in.InternalIPs), in.ExternalIPs...),
			"networks": in.Networks, "tags": in.Tags, "os_login": optBool(in.OSLogin), "serial_port": in.SerialPort,
		}
		// Without the firewall rules the exposure is unknown: keep what was there.
		if !failed[projectID(in.Project)]["firewalls"] {
			ports := []string{}
			if len(in.ExternalIPs) > 0 {
				ports = append(ports, exposure(in, s.Firewalls).Strings()...)
			}
			p["open_ports"], p["internet_exposed"] = ports, len(ports) > 0
		}
		var identityPriv, cloudPlatform, defaultSA bool
		var accounts []string
		for _, a := range in.ServiceAccounts {
			said, _, name := member("serviceAccount:" + a.Email)
			accounts = append(accounts, name)
			full := slices.Contains(a.Scopes, "https://www.googleapis.com/auth/cloud-platform")
			cloudPlatform = cloudPlatform || full
			defaultSA = defaultSA || defaultCompute.MatchString(name)
			if full && len(saVia[said]) > 0 {
				identityPriv = true
			}
			if _, own := g.nodes[said]; !own {
				g.stub(said, "GCPServiceAccount", name)
			}
			g.link("GCPRunsAs", id, said, map[string]any{"scopes": a.Scopes, "cloud_platform": full})
		}
		p["service_accounts"], p["cloud_platform"], p["default_sa"], p["identity_privileged"] = accounts, cloudPlatform, defaultSA, identityPriv
		g.add("GCPInstance", id, in.Name, p)
		g.link("GCPContains", projectID(in.Project), id, nil)
		for _, f := range s.Firewalls {
			if applies(f, in) {
				g.link("GCPAppliesTo", projectID(f.Project)+"/global/firewalls/"+f.Name, id, nil)
			}
		}
	}
	for id, n := range g.stubs {
		if n.label == "GCPServiceAccount" {
			setPrivilege(id, n.props)
		}
	}

	for _, b := range s.Buckets {
		var public any
		if b.PolicyRead {
			public = len(b.PublicRoles) > 0
		}
		id := g.add("GCPBucket", "buckets/"+b.Name, b.Name, map[string]any{
			"projectid": b.Project, "location": b.Location, "public": public, "public_roles": b.PublicRoles,
			"pap_enforced": strings.EqualFold(b.PublicAccessPrevention, "enforced"), "uniform": b.UniformAccess,
		})
		g.link("GCPContains", projectID(b.Project), id, nil)
	}
	return g
}

func orName(name, id string) string {
	if name != "" {
		return name
	}
	return id
}

func optBool(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}

func protoString(p Protocol) string {
	if len(p.Ports) == 0 {
		return p.Protocol
	}
	return p.Protocol + "/" + strings.Join(p.Ports, ",")
}

// parts maps a list call to the labels and relationship types it decides.
var parts = map[string]struct{ labels, types []string }{
	"serviceAccounts": {[]string{"GCPServiceAccount"}, nil},
	"instances":       {[]string{"GCPInstance"}, []string{"GCPRunsAs", "GCPAppliesTo"}},
	"firewalls":       {[]string{"GCPFirewall"}, []string{"GCPAppliesTo"}},
	"buckets":         {[]string{"GCPBucket"}, nil},
}

var indexStatements = []string{
	"CREATE INDEX ON :GCPBase(objectid)",
	"CREATE INDEX ON :GCPBase(projectid)",
}

func nodesQuery(label string) string {
	extra := ""
	if label == "GCPInstance" {
		extra = ":CloudInstance"
	}
	return fmt.Sprintf(`
UNWIND $rows AS row
MERGE (n:GCPBase {objectid: row.objectid})
SET n:%s%s, n += row, n.seen_at = $now, n.stub = null`, label, extra)
}

// Members (and service accounts of projects not collected) are created
// when missing, never overwriting a collected node; their flags are kept
// current while they are stubs.
func stubQuery(label string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MERGE (n:GCPBase {objectid: row.objectid})
ON CREATE SET n:%s, n.stub = true
WITH n, row WHERE n.stub = true
SET n += row.props`, label)
}

func edgesQuery(kind string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MATCH (a:GCPBase {objectid: row.from})
MATCH (b:GCPBase {objectid: row.to})
MERGE (a)-[r:%s]->(b)
SET r += row.props, r.seen_at = $now
RETURN count(r) AS n`, kind)
}

const sweepNodesQuery = `
MATCH (n:GCPBase)
WHERE n.projectid = $project AND n.seen_at <> $now AND any(l IN labels(n) WHERE l IN $labels)
DETACH DELETE n`

const sweepEdgesQuery = `
MATCH (a:GCPBase)-[r]->(b:GCPBase)
WHERE (b.projectid = $project OR a.projectid = $project) AND type(r) IN $types AND r.seen_at <> $now
  AND NOT any(l IN labels(a) + labels(b) WHERE l IN $keep)
DELETE r`

// Bindings on the policy holders this snapshot read.
const sweepBindingsQuery = `
UNWIND $holders AS h
MATCH (:GCPBase)-[r]->(b:GCPBase {objectid: h})
WHERE type(r) IN $types AND r.seen_at <> $now
DELETE r`

const sweepStubsQuery = `
MATCH (n:GCPBase {stub: true}) WHERE NOT (n)--()
DELETE n`

// Stats is what one ingestion did.
type Stats struct {
	Projects, Nodes, Edges, Unresolved                    int
	Instances, Exposed, ServiceAccounts, Buckets, Members int
	CollectErrors                                         int
}

func (s Stats) String() string {
	out := fmt.Sprintf("projects=%d objects=%d relationships=%d instances=%d exposed=%d service-accounts=%d buckets=%d members=%d",
		s.Projects, s.Nodes, s.Edges, s.Instances, s.Exposed, s.ServiceAccounts, s.Buckets, s.Members)
	if s.Unresolved > 0 {
		out += fmt.Sprintf(" unresolved=%d", s.Unresolved)
	}
	if s.CollectErrors > 0 {
		out += fmt.Sprintf(" collect-errors=%d", s.CollectErrors)
	}
	return out
}

// Ingest loads dir/gcp/*.json.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext) (Stats, error) {
	st := Stats{}
	if session == nil {
		return st, errors.New("gcp: graph db session required")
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
	slog.Info("gcp ingested", "stats", st.String())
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

	byLabel := map[string][]any{}
	for _, n := range g.nodes {
		byLabel[n.label] = append(byLabel[n.label], n.props)
	}
	stubsByLabel := map[string][]any{}
	for id, n := range g.stubs {
		if _, own := g.nodes[id]; !own {
			stubsByLabel[n.label] = append(stubsByLabel[n.label], map[string]any{"objectid": id, "props": n.props})
			st.Members++
		}
	}
	for _, l := range sortedKeys(byLabel) {
		rows := byLabel[l]
		for i := 0; i < len(rows); i += batch {
			if _, err := write(nodesQuery(l), map[string]any{"rows": rows[i:min(i+batch, len(rows))], "now": now}); err != nil {
				return fmt.Errorf("gcp %s: %w", l, err)
			}
		}
		st.Nodes += len(rows)
	}
	for _, l := range sortedKeys(stubsByLabel) {
		rows := stubsByLabel[l]
		for i := 0; i < len(rows); i += batch {
			if _, err := write(stubQuery(l), map[string]any{"rows": rows[i:min(i+batch, len(rows))]}); err != nil {
				return fmt.Errorf("gcp %s: %w", l, err)
			}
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
	for _, k := range sortedKeys(byKind) {
		rows := byKind[k]
		var written int64
		for i := 0; i < len(rows); i += batch {
			n, err := write(edgesQuery(k), map[string]any{"rows": rows[i:min(i+batch, len(rows))], "now": now})
			if err != nil {
				return fmt.Errorf("gcp %s: %w", k, err)
			}
			written += n
		}
		st.Edges += int(written)
		st.Unresolved += len(rows) - int(written)
	}

	// Sweep each project, minus the parts that failed.
	failed := failures(s)
	for _, p := range s.Projects {
		f := failed[projectID(p.ID)]
		var labels []string
		keep := []string{}
		skip := map[string]bool{}
		types := []string{"GCPContains"}
		for what, part := range parts {
			if f[what] {
				keep = append(keep, part.labels...)
				for _, t := range part.types {
					skip[t] = true
				}
				continue
			}
			labels = append(labels, part.labels...)
			types = append(types, part.types...)
		}
		types = slices.DeleteFunc(slices.Compact(sortStrings(types)), func(t string) bool { return skip[t] })
		params := map[string]any{"project": p.ID, "now": now, "labels": labels, "types": types, "keep": keep}
		if _, err := write(sweepNodesQuery, params); err != nil {
			return err
		}
		if _, err := write(sweepEdgesQuery, params); err != nil {
			return err
		}
	}
	// Bindings: on every policy read, and on the service accounts of
	// projects whose account policies were all read.
	holders := []string{}
	for _, p := range s.Policies {
		holders = append(holders, p.Resource)
	}
	for _, sa := range s.ServiceAccounts {
		if !failed[projectID(sa.Project)]["serviceAccountPolicy"] {
			holders = append(holders, "serviceAccount:"+strings.ToLower(sa.Email))
		}
	}
	if _, err := write(sweepBindingsQuery, map[string]any{"holders": holders, "types": RoleEdges, "now": now}); err != nil {
		return err
	}
	if _, err := write(sweepStubsQuery, nil); err != nil {
		return err
	}

	st.Projects += len(s.Projects)
	st.CollectErrors += len(s.Errors)
	for _, n := range g.nodes {
		switch n.label {
		case "GCPInstance":
			st.Instances++
			if n.props["internet_exposed"] == true {
				st.Exposed++
			}
		case "GCPServiceAccount":
			st.ServiceAccounts++
		case "GCPBucket":
			st.Buckets++
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortStrings(s []string) []string { sort.Strings(s); return s }
