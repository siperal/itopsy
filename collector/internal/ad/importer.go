// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package ad

import (
	"context"
	"fmt"
	"log"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

const batchSize = 2000

// edgeBatch groups all pending rows for one fixed Cypher query so they can
// be sent in UNWIND-batched chunks.
type edgeBatch struct {
	query string
	rows  []map[string]any
}

// Importer accumulates nodes and edges across every file in the export and
// flushes them in dependency order: real nodes -> stub endpoint nodes ->
// relationships. This ordering (rather than per-file, in-file-order
// processing) is what lets an edge reference an endpoint defined in a file
// that hasn't been read yet, or an endpoint that never appears as a "real"
// node in this export at all (foreign-domain SIDs, well-known SIDs, objects
// out of collection scope).
type Importer struct {
	ctx     context.Context
	session neo4j.SessionWithContext

	stubs map[string]string // objectid -> label
	edges map[string]*edgeBatch

	// objectid -> principalSID -> {GetChanges seen, GetChangesAll seen}
	// used to derive a single DCSync edge per (principal, domain) pair.
	getChanges map[string]map[string]*[2]bool
}

func NewImporter(ctx context.Context, session neo4j.SessionWithContext) *Importer {
	return &Importer{
		ctx:        ctx,
		session:    session,
		stubs:      make(map[string]string),
		edges:      make(map[string]*edgeBatch),
		getChanges: make(map[string]map[string]*[2]bool),
	}
}

func (im *Importer) addStub(objectID, objectType string) {
	if objectID == "" {
		return
	}
	if _, ok := im.stubs[objectID]; !ok {
		im.stubs[objectID] = labelFor(objectType)
	}
}

func (im *Importer) addEdge(key, query string, row map[string]any) {
	b, ok := im.edges[key]
	if !ok {
		b = &edgeBatch{query: query}
		im.edges[key] = b
	}
	b.rows = append(b.rows, row)
}

// runBatched sends rows to Memgraph in chunks of batchSize via UNWIND.
func (im *Importer) runBatched(query string, rows []map[string]any) error {
	for i := 0; i < len(rows); i += batchSize {
		end := i + batchSize
		if end > len(rows) {
			end = len(rows)
		}
		chunk := rows[i:end]
		_, err := im.session.ExecuteWrite(im.ctx, func(tx neo4j.ManagedTransaction) (any, error) {
			res, err := tx.Run(im.ctx, query, map[string]any{"rows": chunk})
			if err != nil {
				return nil, err
			}
			return res.Consume(im.ctx)
		})
		if err != nil {
			return fmt.Errorf("batch %d-%d: %w", i, end, err)
		}
	}
	return nil
}

func (im *Importer) EnsureIndexes() {
	for _, stmt := range indexStatements {
		// Auto-commit: Memgraph refuses DDL inside an explicit transaction.
		res, err := im.session.Run(im.ctx, stmt, nil)
		if err == nil {
			_, err = res.Consume(im.ctx)
		}
		if err != nil {
			// Non-fatal: index may already exist under a different plan, or
			// this Memgraph version phrases index DDL slightly differently.
			log.Printf("index warning (%s): %v", stmt, err)
		}
	}
}

// mergeNodes upserts a batch of real, fully-known nodes immediately.
func (im *Importer) mergeNodes(label string, rows []map[string]any) error {
	if len(rows) == 0 {
		return nil
	}
	return im.runBatched(mergeNodeQuery(label), rows)
}

// processCommon handles the fields every node type shares: ContainedBy
// (-> Contains edge) and Aces (-> ACE edges / DCSync).
func (im *Importer) processCommon(objectID string, cf containerFields) {
	if cf.ContainedBy != nil && cf.ContainedBy.ObjectIdentifier != "" {
		im.addStub(cf.ContainedBy.ObjectIdentifier, cf.ContainedBy.ObjectType)
		im.addEdge("Contains", qContains, map[string]any{
			"parent": cf.ContainedBy.ObjectIdentifier,
			"child":  objectID,
		})
	}

	for _, ace := range cf.Aces {
		if ace.PrincipalSID == "" {
			continue
		}
		im.addStub(ace.PrincipalSID, ace.PrincipalType)

		if ace.RightName == "GetChanges" || ace.RightName == "GetChangesAll" {
			perObj, ok := im.getChanges[objectID]
			if !ok {
				perObj = make(map[string]*[2]bool)
				im.getChanges[objectID] = perObj
			}
			pair, ok := perObj[ace.PrincipalSID]
			if !ok {
				pair = &[2]bool{}
				perObj[ace.PrincipalSID] = pair
			}
			if ace.RightName == "GetChanges" {
				pair[0] = true
			} else {
				pair[1] = true
			}
			continue
		}

		relType, skip := aceRelType(ace.RightName)
		if skip {
			continue
		}
		im.addEdge("ACE:"+relType, aceEdgeQuery(relType), map[string]any{
			"principal":   ace.PrincipalSID,
			"object":      objectID,
			"isinherited": ace.IsInherited,
		})
	}
}

// ---- Per-type import ----

func (im *Importer) ImportUsers(f UsersFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, u := range f.Data {
		if u.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": u.ObjectIdentifier, "props": u.Properties})
		im.processCommon(u.ObjectIdentifier, u.containerFields)

		if u.PrimaryGroupSID != "" {
			im.addStub(u.PrimaryGroupSID, "Group")
			im.addEdge("MemberOf", qMemberOf, map[string]any{"member": u.ObjectIdentifier, "group": u.PrimaryGroupSID})
		}
		for _, d := range u.AllowedToDelegate {
			im.addStub(d.ObjectIdentifier, d.ObjectType)
			im.addEdge("AllowedToDelegate", qAllowedToDelegate, map[string]any{"src": u.ObjectIdentifier, "dst": d.ObjectIdentifier})
		}
		for _, h := range u.HasSIDHistory {
			im.addStub(h.ObjectIdentifier, h.ObjectType)
			im.addEdge("HasSIDHistory", qHasSIDHistory, map[string]any{"src": u.ObjectIdentifier, "dst": h.ObjectIdentifier})
		}
		for _, s := range u.SPNTargets {
			if s.ComputerSID == "" {
				continue
			}
			im.addStub(s.ComputerSID, "Computer")
			im.addEdge("SQLAdmin", qSQLAdmin, map[string]any{"user": u.ObjectIdentifier, "computer": s.ComputerSID, "port": s.Port})
		}
	}
	return im.mergeNodes("User", rows)
}

func (im *Importer) ImportComputers(f ComputersFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, c := range f.Data {
		if c.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": c.ObjectIdentifier, "props": c.Properties})
		im.processCommon(c.ObjectIdentifier, c.containerFields)

		if c.PrimaryGroupSID != "" {
			im.addStub(c.PrimaryGroupSID, "Group")
			im.addEdge("MemberOf", qMemberOf, map[string]any{"member": c.ObjectIdentifier, "group": c.PrimaryGroupSID})
		}
		for _, d := range c.AllowedToDelegate {
			im.addStub(d.ObjectIdentifier, d.ObjectType)
			im.addEdge("AllowedToDelegate", qAllowedToDelegate, map[string]any{"src": c.ObjectIdentifier, "dst": d.ObjectIdentifier})
		}
		for _, p := range c.AllowedToAct {
			im.addStub(p.ObjectIdentifier, p.ObjectType)
			im.addEdge("AllowedToAct", qAllowedToAct, map[string]any{"principal": p.ObjectIdentifier, "computer": c.ObjectIdentifier})
		}
		for _, h := range c.HasSIDHistory {
			im.addStub(h.ObjectIdentifier, h.ObjectType)
			im.addEdge("HasSIDHistory", qHasSIDHistory, map[string]any{"src": c.ObjectIdentifier, "dst": h.ObjectIdentifier})
		}
		for _, d := range c.DumpSMSAPassword {
			im.addStub(d.ObjectIdentifier, d.ObjectType)
			im.addEdge("DumpSMSAPassword", qDumpSMSAPassword, map[string]any{"computer": c.ObjectIdentifier, "target": d.ObjectIdentifier})
		}
		for _, blk := range []SessionsBlock{c.Sessions, c.PrivilegedSessions, c.RegistrySessions} {
			for _, s := range blk.Results {
				if s.UserSID == "" {
					continue
				}
				im.addStub(s.UserSID, "User")
				im.addEdge("HasSession", qHasSession, map[string]any{"computer": c.ObjectIdentifier, "user": s.UserSID})
			}
		}
	}
	return im.mergeNodes("Computer", rows)
}

func (im *Importer) ImportGroups(f GroupsFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, g := range f.Data {
		if g.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": g.ObjectIdentifier, "props": g.Properties})
		im.processCommon(g.ObjectIdentifier, g.containerFields)

		for _, m := range g.Members {
			im.addStub(m.ObjectIdentifier, m.ObjectType)
			im.addEdge("MemberOf", qMemberOf, map[string]any{"member": m.ObjectIdentifier, "group": g.ObjectIdentifier})
		}
	}
	return im.mergeNodes("Group", rows)
}

func (im *Importer) ImportDomains(f DomainsFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, d := range f.Data {
		if d.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": d.ObjectIdentifier, "props": d.Properties})
		im.processCommon(d.ObjectIdentifier, d.containerFields)

		for _, l := range d.Links {
			im.addStub(l.GUID, "GPO")
			im.addEdge("GPLink", qGPLink, map[string]any{"gpo": l.GUID, "target": d.ObjectIdentifier, "enforced": l.IsEnforced})
		}
		im.processGPOChanges(d.GPOChanges)

		for _, t := range d.Trusts {
			if t.TargetDomainSid == "" {
				continue
			}
			im.addStub(t.TargetDomainSid, "Domain")
			src, dst := d.ObjectIdentifier, t.TargetDomainSid
			switch t.TrustDirection {
			case "Inbound":
				src, dst = t.TargetDomainSid, d.ObjectIdentifier
			case "Bidirectional":
				im.addEdge("TrustedBy", qTrustedBy, map[string]any{
					"src": t.TargetDomainSid, "dst": d.ObjectIdentifier,
					"trusttype": t.TrustType, "transitive": t.IsTransitive, "sidfiltering": t.SidFilteringEnabled,
				})
				// fall through: also add the Outbound-direction edge below
			}
			im.addEdge("TrustedBy", qTrustedBy, map[string]any{
				"src": src, "dst": dst,
				"trusttype": t.TrustType, "transitive": t.IsTransitive, "sidfiltering": t.SidFilteringEnabled,
			})
		}
	}
	return im.mergeNodes("Domain", rows)
}

func (im *Importer) ImportOus(f OusFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, o := range f.Data {
		if o.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": o.ObjectIdentifier, "props": o.Properties})
		im.processCommon(o.ObjectIdentifier, o.containerFields)

		for _, l := range o.Links {
			im.addStub(l.GUID, "GPO")
			im.addEdge("GPLink", qGPLink, map[string]any{"gpo": l.GUID, "target": o.ObjectIdentifier, "enforced": l.IsEnforced})
		}
		im.processGPOChanges(o.GPOChanges)
	}
	return im.mergeNodes("OU", rows)
}

// processGPOChanges expands the pre-resolved GPO-derived local group
// membership block into the four corresponding CE relationship types. The
// AffectedComputers list is already resolved by the collector (it walked
// the OU tree and GPO links for us), so this is a straight cross product,
// not a re-derivation of GPO applicability.
func (im *Importer) processGPOChanges(gc GPOChanges) {
	type pair struct {
		principals []SimpleNode
		relType    string
	}
	groups := []pair{
		{gc.LocalAdmins, "AdminTo"},
		{gc.RemoteDesktopUsers, "CanRDP"},
		{gc.DcomUsers, "ExecuteDCOM"},
		{gc.PSRemoteUsers, "CanPSRemote"},
	}
	if len(gc.AffectedComputers) == 0 {
		return
	}
	for _, grp := range groups {
		if len(grp.principals) == 0 {
			continue
		}
		key := "GPO:" + grp.relType
		query := gpoRightEdgeQuery(grp.relType)
		for _, p := range grp.principals {
			im.addStub(p.ObjectIdentifier, p.ObjectType)
			for _, comp := range gc.AffectedComputers {
				im.addStub(comp.ObjectIdentifier, "Computer")
				im.addEdge(key, query, map[string]any{"principal": p.ObjectIdentifier, "computer": comp.ObjectIdentifier})
			}
		}
	}
}

func (im *Importer) ImportContainers(f ContainersFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, c := range f.Data {
		if c.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": c.ObjectIdentifier, "props": c.Properties})
		im.processCommon(c.ObjectIdentifier, c.containerFields)
	}
	return im.mergeNodes("Container", rows)
}

func (im *Importer) ImportGPOs(f GPOsFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, g := range f.Data {
		if g.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": g.ObjectIdentifier, "props": g.Properties})
		im.processCommon(g.ObjectIdentifier, g.containerFields)
	}
	return im.mergeNodes("GPO", rows)
}

func (im *Importer) ImportEnterpriseCAs(f EnterpriseCAsFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, e := range f.Data {
		if e.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": e.ObjectIdentifier, "props": e.Properties})
		im.processCommon(e.ObjectIdentifier, e.containerFields)

		for _, t := range e.EnabledCertTemplates {
			im.addStub(t.ObjectIdentifier, "CertTemplate")
			im.addEdge("PublishedTo", gpoRightEdgeQuery("PublishedTo"), map[string]any{"principal": t.ObjectIdentifier, "computer": e.ObjectIdentifier})
		}
		if e.HostingComputer != "" {
			im.addStub(e.HostingComputer, "Computer")
			im.addEdge("HostsCAService", gpoRightEdgeQuery("HostsCAService"), map[string]any{"principal": e.HostingComputer, "computer": e.ObjectIdentifier})
		}
	}
	return im.mergeNodes("EnterpriseCA", rows)
}

func (im *Importer) ImportRootCAs(f RootCAsFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, r := range f.Data {
		if r.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": r.ObjectIdentifier, "props": r.Properties})
		im.processCommon(r.ObjectIdentifier, r.containerFields)
		if r.DomainSID != "" {
			im.addStub(r.DomainSID, "Domain")
			im.addEdge("RootCAFor", gpoRightEdgeQuery("RootCAFor"), map[string]any{"principal": r.ObjectIdentifier, "computer": r.DomainSID})
		}
	}
	return im.mergeNodes("RootCA", rows)
}

func (im *Importer) ImportNTAuthStores(f NTAuthStoresFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, n := range f.Data {
		if n.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": n.ObjectIdentifier, "props": n.Properties})
		im.processCommon(n.ObjectIdentifier, n.containerFields)
		if n.DomainSID != "" {
			im.addStub(n.DomainSID, "Domain")
			im.addEdge("NTAuthStoreFor", gpoRightEdgeQuery("NTAuthStoreFor"), map[string]any{"principal": n.ObjectIdentifier, "computer": n.DomainSID})
		}
	}
	return im.mergeNodes("NTAuthStore", rows)
}

func (im *Importer) ImportCertTemplates(f CertTemplatesFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, c := range f.Data {
		if c.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": c.ObjectIdentifier, "props": c.Properties})
		im.processCommon(c.ObjectIdentifier, c.containerFields)
	}
	return im.mergeNodes("CertTemplate", rows)
}

func (im *Importer) ImportAIACAs(f AIACAsFile) error {
	rows := make([]map[string]any, 0, len(f.Data))
	for _, a := range f.Data {
		if a.ObjectIdentifier == "" {
			continue
		}
		rows = append(rows, map[string]any{"objectid": a.ObjectIdentifier, "props": a.Properties})
		im.processCommon(a.ObjectIdentifier, a.containerFields)
	}
	return im.mergeNodes("AIACA", rows)
}

// Flush runs stub-node creation and every accumulated edge batch. Call once
// after every input file has been processed.
func (im *Importer) Flush() error {
	// DCSync: a principal holding both GetChanges and GetChangesAll on the
	// same object.
	for objectID, perObj := range im.getChanges {
		for principalSID, pair := range perObj {
			if pair[0] && pair[1] {
				im.addEdge("DCSync", qDCSync, map[string]any{"principal": principalSID, "domain": objectID})
			}
		}
	}

	log.Printf("flushing %d stub node(s)", len(im.stubs))
	byLabel := make(map[string][]map[string]any)
	for id, label := range im.stubs {
		byLabel[label] = append(byLabel[label], map[string]any{"objectid": id})
	}
	for label, rows := range byLabel {
		if err := im.runBatched(mergeStubQuery(label), rows); err != nil {
			return fmt.Errorf("stub nodes (%s): %w", label, err)
		}
	}

	for key, b := range im.edges {
		log.Printf("flushing %d edge(s) for %s", len(b.rows), key)
		if err := im.runBatched(b.query, b.rows); err != nil {
			return fmt.Errorf("edges (%s): %w", key, err)
		}
	}
	return nil
}
