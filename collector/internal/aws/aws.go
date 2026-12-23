// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package aws ingests Itopsy AWS snapshots (aws/*.json, written by package
// awscollect) into the graph.
//
// Graph model. Every node has the AWSBase label, objectid (the ARN, or the
// account id), name and accountid:
//
//	(:AWSBase:AWSAccount {objectid: <account id>, external?})
//	(:AWSBase:AWSVPC), (:AWSBase:AWSSubnet), (:AWSBase:AWSSecurityGroup {open_ports, open_all})
//	(:AWSBase:AWSInstance:CloudInstance {id, state, private_ips, public_ip, imds_v1, ...})
//	(:AWSBase:AWSIAMUser|AWSIAMGroup|AWSIAMRole {admin, escalate, privileged_via, ...})
//	(:AWSBase:AWSIAMPolicy {aws_managed, admin, escalate})
//	(:AWSBase:AWSS3Bucket {public, block_public, ...})
//
//	(:AWSAccount)-[:AWSContains]->(x)            every object of the account
//	(:AWSSubnet|AWSSecurityGroup)-[:AWSInVPC]->(:AWSVPC)
//	(:AWSInstance)-[:AWSInSubnet]->(:AWSSubnet)
//	(:AWSInstance)-[:AWSHasSecurityGroup]->(:AWSSecurityGroup)
//	(:AWSInstance)-[:AWSInstanceRole]->(:AWSIAMRole)          its instance profile
//	(:AWSIAMUser)-[:AWSMemberOf]->(:AWSIAMGroup)
//	(principal)-[:AWSAttachedPolicy]->(:AWSIAMPolicy)
//	(principal or account)-[:AWSCanAssume]->(:AWSIAMRole)      from the trust policy
//
// A snapshot covers a whole account, so objects of the account that it no
// longer lists are removed, except in parts it could not read (a failed
// region, a denied IAM or S3 call).
//
// Links to scanned hosts and agent devices are made by package correlate.
package aws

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
)

// Folder holds the snapshots of one ingestion (aws/*.json).
const Folder = "aws"

const batch = 500

// AdminPorts are the inbound ports flagged when open to the internet.
var AdminPorts = []int{22, 23, 3389, 5985, 5986, 1433, 1521, 3306, 5432, 6379, 9200, 27017, 11211, 2375, 2379, 6443, 10250}

type node struct {
	label string
	props map[string]any
}

type edge struct {
	kind, from, to string
	props          map[string]any
}

type graph struct {
	account string
	nodes   map[string]node
	edges   []edge
	stubs   []string // external accounts named by trust policies
}

func (g *graph) add(label, id, name string, p map[string]any) {
	p["objectid"], p["name"], p["accountid"] = id, name, g.account
	g.nodes[id] = node{label: label, props: p}
	if label != "AWSAccount" {
		g.edges = append(g.edges, edge{kind: "AWSContains", from: g.account, to: id})
	}
}

func (g *graph) link(kind, from, to string, props map[string]any) {
	if from == "" || to == "" {
		return
	}
	g.edges = append(g.edges, edge{kind: kind, from: from, to: to, props: props})
}

func arn(service, region, account, resource string) string {
	return fmt.Sprintf("arn:aws:%s:%s:%s:%s", service, region, account, resource)
}

// iamName is NAME@ACCOUNT, upper case, as AD and Entra names are.
func iamName(name, account string) string { return strings.ToUpper(name) + "@" + account }

func orID(name, id string) string {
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

// openToInternet lists the inbound rules of a group open to 0.0.0.0/0 or ::/0
// as "tcp/22", "udp/53", "tcp/1000-2000" or "all".
func openToInternet(sg SecurityGroup) (ports []string, all bool) {
	seen := map[string]bool{}
	for _, r := range sg.Ingress {
		if !slices.Contains(r.CIDRs, "0.0.0.0/0") && !slices.Contains(r.IPv6CIDRs, "::/0") {
			continue
		}
		var p string
		switch {
		case r.Protocol == "-1" || ((r.Protocol == "tcp" || r.Protocol == "6") && r.FromPort <= 0 && (r.ToPort == -1 || r.ToPort >= 65535)):
			p, all = "all", true
		case r.FromPort == r.ToPort:
			p = fmt.Sprintf("%s/%d", r.Protocol, r.FromPort)
		default:
			p = fmt.Sprintf("%s/%d-%d", r.Protocol, r.FromPort, r.ToPort)
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	sort.Strings(ports)
	return ports, all
}

// build turns a snapshot into nodes and edges.
func build(s *Snapshot) *graph {
	acct := s.Account.ID
	g := &graph{account: acct, nodes: map[string]node{}}

	ap := map[string]any{
		"alias": s.Account.Alias, "external": false, "collected": s.Collected, "regions": s.Regions,
		"root_mfa": optBool(s.Account.RootMFA), "root_access_keys": optBool(s.Account.RootAccessKeys),
		"root_last_used": s.Account.RootLastUsed, "pwpolicy_known": s.Account.PasswordPolicyKnown,
		"pwpolicy_present": s.Account.PasswordPolicy != nil, "collect_errors": len(s.Errors),
	}
	if pp := s.Account.PasswordPolicy; pp != nil {
		ap["pwpolicy_minlength"] = pp.MinLength
		ap["pwpolicy_complexity"] = pp.RequireSymbols && pp.RequireNumbers && pp.RequireUpper && pp.RequireLower
		ap["pwpolicy_reuse"] = pp.ReusePrevent
	}
	g.add("AWSAccount", acct, orID(s.Account.Alias, acct), ap)

	vpcs := map[string]string{}
	for _, v := range s.VPCs {
		id := arn("ec2", v.Region, acct, "vpc/"+v.ID)
		vpcs[v.ID] = id
		g.add("AWSVPC", id, orID(v.Name, v.ID), map[string]any{"id": v.ID, "region": v.Region, "cidr": v.CIDR, "isdefault": v.IsDefault})
	}
	subnets := map[string]string{}
	for _, sn := range s.Subnets {
		id := arn("ec2", sn.Region, acct, "subnet/"+sn.ID)
		subnets[sn.ID] = id
		g.add("AWSSubnet", id, orID(sn.Name, sn.ID), map[string]any{"id": sn.ID, "region": sn.Region, "cidr": sn.CIDR, "az": sn.AZ, "mappublicip": sn.PublicIP})
		g.link("AWSInVPC", id, vpcs[sn.VPCID], nil)
	}
	sgs := map[string]string{}
	for _, sg := range s.SecurityGroups {
		id := arn("ec2", sg.Region, acct, "security-group/"+sg.ID)
		sgs[sg.ID] = id
		ports, all := openToInternet(sg)
		g.add("AWSSecurityGroup", id, sg.Name+" ("+sg.ID+")", map[string]any{
			"id": sg.ID, "region": sg.Region, "groupname": sg.Name, "description": sg.Description,
			"open_ports": ports, "open_all": all, "rules": len(sg.Ingress),
		})
		g.link("AWSInVPC", id, vpcs[sg.VPCID], nil)
	}

	// IAM: managed policies first, then who holds them.
	policyAccess := map[string]Access{}
	for _, p := range s.IAM.Policies {
		a := DocumentAccess(p.Document)
		if p.ARN == AdministratorAccess {
			a.Admin = true
		}
		policyAccess[p.ARN] = a
		g.add("AWSIAMPolicy", p.ARN, p.Name, map[string]any{"aws_managed": p.AWSManaged, "attachments": p.Attachments, "admin": a.Admin, "escalate": a.Escalate})
	}
	// access of a principal from its own attached and inline policies, and why.
	access := func(attached []string, inline []InlinePolicy) (Access, []string) {
		var a Access
		var via []string
		for _, p := range attached {
			pa := policyAccess[p]
			if p == AdministratorAccess {
				pa.Admin = true
			}
			if pa.Privileged() {
				via = append(via, p[strings.LastIndex(p, "/")+1:])
			}
			a = a.Or(pa)
		}
		for _, p := range inline {
			if pa := DocumentAccess(p.Document); pa.Privileged() {
				via = append(via, p.Name+" (inline)")
				a = a.Or(pa)
			}
		}
		return a, via
	}
	setAccess := func(p map[string]any, a Access, via []string) {
		p["admin"], p["escalate"], p["privileged_via"] = a.Admin, a.Escalate, via
	}

	groups := map[string]string{}
	groupAccess := map[string]Access{}
	for _, gr := range s.IAM.Groups {
		groups[gr.Name] = gr.ARN
		a, via := access(gr.AttachedPolicies, gr.InlinePolicies)
		groupAccess[gr.Name] = a
		p := map[string]any{"groupname": gr.Name}
		setAccess(p, a, via)
		g.add("AWSIAMGroup", gr.ARN, iamName(gr.Name, acct), p)
		for _, pol := range gr.AttachedPolicies {
			g.link("AWSAttachedPolicy", gr.ARN, pol, nil)
		}
	}
	for _, u := range s.IAM.Users {
		a, via := access(u.AttachedPolicies, u.InlinePolicies)
		for _, gn := range u.Groups {
			if ga := groupAccess[gn]; ga.Privileged() {
				a = a.Or(ga)
				via = append(via, "group "+gn)
			}
			g.link("AWSMemberOf", u.ARN, groups[gn], nil)
		}
		p := map[string]any{"username": u.Name, "created": u.Created, "credential_report": s.IAM.CredentialReport}
		if s.IAM.CredentialReport {
			var rotated, used []string
			for _, k := range u.AccessKeys {
				if k.Active {
					rotated, used = append(rotated, k.Rotated), append(used, k.LastUsed)
				}
			}
			p["password"], p["password_last_used"], p["mfa"] = u.Password, u.PasswordLastUsed, u.MFA
			p["key_active"], p["key_rotated"], p["key_last_used"] = len(rotated) > 0, rotated, used
		}
		setAccess(p, a, via)
		g.add("AWSIAMUser", u.ARN, iamName(u.Name, acct), p)
		for _, pol := range u.AttachedPolicies {
			g.link("AWSAttachedPolicy", u.ARN, pol, nil)
		}
	}

	profiles := map[string]string{} // instance profile ARN → role ARN
	principals := map[string]bool{}
	for _, u := range s.IAM.Users {
		principals[u.ARN] = true
	}
	for _, r := range s.IAM.Roles {
		principals[r.ARN] = true
	}
	stubs := map[string]bool{}
	for _, r := range s.IAM.Roles {
		a, via := access(r.AttachedPolicies, r.InlinePolicies)
		t := TrustPolicy(r.TrustPolicy)
		var external []string
		for _, pr := range t.AWS {
			if pa := PrincipalAccount(pr); pa != "" && pa != acct && !slices.Contains(external, pa) {
				external = append(external, pa)
			}
		}
		p := map[string]any{
			"rolename": r.Name, "path": r.Path, "last_used": r.LastUsed,
			"service_linked": strings.HasPrefix(r.Path, "/aws-service-role/"),
			"trust_anyone":   t.Anyone, "trust_services": t.Services, "trust_federated": t.Federated,
			"trust_accounts": external, "trust_external_id": t.ExternalID,
		}
		setAccess(p, a, via)
		g.add("AWSIAMRole", r.ARN, iamName(r.Name, acct), p)
		for _, pol := range r.AttachedPolicies {
			g.link("AWSAttachedPolicy", r.ARN, pol, nil)
		}
		for _, ip := range r.InstanceProfiles {
			profiles[ip] = r.ARN
		}
		for _, pr := range t.AWS {
			switch pa := PrincipalAccount(pr); {
			case principals[pr]:
				g.link("AWSCanAssume", pr, r.ARN, nil)
			case pa == "":
				// A principal id (deleted user or role): nothing to link.
			case IsAccountRoot(pr) || pa != acct:
				// The whole account, or a principal of another account: from
				// the account node (a stub when it is not collected).
				if pa != acct && !stubs[pa] {
					stubs[pa] = true
					g.stubs = append(g.stubs, pa)
				}
				g.link("AWSCanAssume", pa, r.ARN, map[string]any{"principal": pr})
			}
		}
	}

	for _, in := range s.Instances {
		if in.State == "terminated" {
			continue
		}
		id := arn("ec2", in.Region, acct, "instance/"+in.ID)
		ips := slices.Clone(in.PrivateIPs)
		if in.PublicIP != "" {
			ips = append(ips, in.PublicIP)
		}
		g.add("AWSInstance", id, orID(in.Name, in.ID), map[string]any{
			"id": in.ID, "region": in.Region, "state": in.State, "type": in.Type, "image": in.Image, "platform": in.Platform,
			"private_ips": in.PrivateIPs, "public_ip": in.PublicIP, "ips": ips, "private_dns": in.PrivateDNS,
			"public_dns": in.PublicDNS, "imds_v1": in.IMDSTokens == "optional", "launched": in.Launched,
			"instance_profile": in.InstanceProfile,
		})
		g.link("AWSInSubnet", id, subnets[in.SubnetID], nil)
		for _, sg := range in.SecurityGroups {
			g.link("AWSHasSecurityGroup", id, sgs[sg], nil)
		}
		g.link("AWSInstanceRole", id, profiles[in.InstanceProfile], nil)
	}

	for _, b := range s.Buckets {
		id := "arn:aws:s3:::" + b.Name
		var public any
		if b.PolicyPublic != nil || b.ACLPublic != nil {
			public = (b.PolicyPublic != nil && *b.PolicyPublic) || (b.ACLPublic != nil && *b.ACLPublic)
		}
		g.add("AWSS3Bucket", id, b.Name, map[string]any{
			"region": b.Region, "created": b.Created, "block_public": optBool(b.BlockPublic),
			"policy_public": optBool(b.PolicyPublic), "acl_public": optBool(b.ACLPublic), "public": public,
		})
	}
	return g
}

// failures says which parts of the account the snapshot could not read.
type failures struct {
	regions        []string
	iam, s3, ec2Up bool
}

func readFailures(s *Snapshot) failures {
	var f failures
	for _, e := range s.Errors {
		switch {
		case strings.HasPrefix(e, "iam:GetAccountAuthorizationDetails"):
			f.iam = true
		case strings.HasPrefix(e, "s3:ListBuckets"):
			f.s3 = true
		case strings.HasPrefix(e, "ec2:DescribeRegions"):
			f.ec2Up = true
		case strings.HasPrefix(e, "ec2:"):
			// "ec2:DescribeVpcs eu-west-1: ..."
			if parts := strings.Fields(e); len(parts) >= 2 {
				f.regions = append(f.regions, strings.TrimSuffix(parts[1], ":"))
			}
		}
	}
	return f
}

var indexStatements = []string{
	"CREATE INDEX ON :AWSBase(objectid)",
	"CREATE INDEX ON :AWSBase(accountid)",
	"CREATE INDEX ON :AWSInstance(id)",
}

func nodesQuery(label string) string {
	extra := ""
	if label == "AWSInstance" {
		extra = ":CloudInstance"
	}
	return fmt.Sprintf(`
UNWIND $rows AS row
MERGE (n:AWSBase {objectid: row.objectid})
SET n:%s%s, n += row, n.seen_at = $now`, label, extra)
}

func edgesQueryFor(kind string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MATCH (a:AWSBase {objectid: row.from})
MATCH (b:AWSBase {objectid: row.to})
MERGE (a)-[r:%s]->(b)
SET r += row.props, r.seen_at = $now
RETURN count(r) AS n`, kind)
}

// External accounts named in trust policies: created as stubs, never
// overwriting an account that was collected itself.
const stubsQuery = `
UNWIND $ids AS id
MERGE (a:AWSBase {objectid: id})
ON CREATE SET a:AWSAccount, a.name = id, a.accountid = id, a.external = true
SET a.seen_at = CASE WHEN a.external THEN $now ELSE a.seen_at END`

const sweepNodesQuery = `
MATCH (n:AWSBase)
WHERE n.accountid = $account AND n.seen_at <> $now AND coalesce(n.external, false) = false
  AND any(l IN labels(n) WHERE l IN $labels)
  AND NOT coalesce(n.region, '') IN $keepRegions
DETACH DELETE n`

const sweepEdgesQuery = `
MATCH (a:AWSBase)-[r]->(b:AWSBase)
WHERE (a.accountid = $account OR b.accountid = $account) AND type(r) IN $types AND r.seen_at <> $now
  AND NOT coalesce(a.region, '') IN $keepRegions AND NOT coalesce(b.region, '') IN $keepRegions
DELETE r`

// Stubs no trust policy names any more.
const sweepStubsQuery = `
MATCH (a:AWSAccount {external: true}) WHERE NOT (a)--()
DELETE a`

// Stats is what one ingestion did.
type Stats struct {
	Accounts, Nodes, Edges, Unresolved, Instances, Users, Roles, Buckets int
	CollectErrors                                                        int
}

func (s Stats) String() string {
	out := fmt.Sprintf("accounts=%d objects=%d relationships=%d instances=%d users=%d roles=%d buckets=%d",
		s.Accounts, s.Nodes, s.Edges, s.Instances, s.Users, s.Roles, s.Buckets)
	if s.Unresolved > 0 {
		out += fmt.Sprintf(" unresolved=%d", s.Unresolved)
	}
	if s.CollectErrors > 0 {
		out += fmt.Sprintf(" collect-errors=%d", s.CollectErrors)
	}
	return out
}

// Ingest loads dir/aws/*.json.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext) (Stats, error) {
	st := Stats{}
	if session == nil {
		return st, errors.New("aws: graph db session required")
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
	slog.Info("aws ingested", "stats", st.String())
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
	labels := make([]string, 0, len(byLabel))
	for l := range byLabel {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for _, l := range labels {
		rows := byLabel[l]
		for i := 0; i < len(rows); i += batch {
			if _, err := write(nodesQuery(l), map[string]any{"rows": rows[i:min(i+batch, len(rows))], "now": now}); err != nil {
				return fmt.Errorf("aws %s: %w", l, err)
			}
		}
		st.Nodes += len(rows)
	}
	if len(g.stubs) > 0 {
		if _, err := write(stubsQuery, map[string]any{"ids": g.stubs, "now": now}); err != nil {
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
			n, err := write(edgesQueryFor(k), map[string]any{"rows": rows[i:min(i+batch, len(rows))], "now": now})
			if err != nil {
				return fmt.Errorf("aws %s: %w", k, err)
			}
			written += n
		}
		st.Edges += int(written)
		st.Unresolved += len(rows) - int(written)
	}

	// Sweep what this snapshot covers but no longer lists.
	f := readFailures(s)
	sweepLabels := []string{}
	sweepTypes := []string{"AWSContains"}
	if !f.ec2Up {
		sweepLabels = append(sweepLabels, "AWSVPC", "AWSSubnet", "AWSSecurityGroup", "AWSInstance")
		sweepTypes = append(sweepTypes, "AWSInVPC", "AWSInSubnet", "AWSHasSecurityGroup", "AWSInstanceRole")
	}
	if !f.iam {
		sweepLabels = append(sweepLabels, "AWSIAMUser", "AWSIAMGroup", "AWSIAMRole", "AWSIAMPolicy")
		sweepTypes = append(sweepTypes, "AWSMemberOf", "AWSAttachedPolicy", "AWSCanAssume")
	}
	if !f.s3 {
		sweepLabels = append(sweepLabels, "AWSS3Bucket")
	}
	keep := f.regions
	if keep == nil {
		keep = []string{}
	}
	params := map[string]any{"account": s.Account.ID, "now": now, "labels": sweepLabels, "types": sweepTypes, "keepRegions": keep}
	if _, err := write(sweepNodesQuery, params); err != nil {
		return err
	}
	if _, err := write(sweepEdgesQuery, params); err != nil {
		return err
	}
	if _, err := write(sweepStubsQuery, nil); err != nil {
		return err
	}

	st.Accounts++
	st.CollectErrors += len(s.Errors)
	for _, n := range g.nodes {
		switch n.label {
		case "AWSInstance":
			st.Instances++
		case "AWSIAMUser":
			st.Users++
		case "AWSIAMRole":
			st.Roles++
		case "AWSS3Bucket":
			st.Buckets++
		}
	}
	return nil
}
