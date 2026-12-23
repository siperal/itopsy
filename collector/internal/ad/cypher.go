// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package ad

import (
	"fmt"
	"regexp"
)

// labelFor maps a BloodHound CE object type name (as it appears verbatim in
// PrincipalType / ObjectType / meta.type-derived context) to the node label
// used in the graph. BloodHound's own PrincipalType/ObjectType values already
// match these labels 1:1 (User, Computer, Group, Domain, OU, GPO, Container,
// EnterpriseCA, RootCA, AIACA, NTAuthStore, CertTemplate, Base) so this is
// mostly an identity + normalization/whitelist step.
var validLabels = map[string]bool{
	"User": true, "Computer": true, "Group": true, "Domain": true, "OU": true,
	"GPO": true, "Container": true, "EnterpriseCA": true, "RootCA": true,
	"AIACA": true, "NTAuthStore": true, "CertTemplate": true, "Base": true,
}

func labelFor(objectType string) string {
	if validLabels[objectType] {
		return objectType
	}
	if objectType == "" {
		return "Base"
	}
	// Unknown/future type from a newer collector: keep it, but sanitize so
	// it can't break out of the label position in generated Cypher.
	return sanitizeIdentifier(objectType)
}

var identRe = regexp.MustCompile(`[^A-Za-z0-9_]`)

// sanitizeIdentifier restricts a string to [A-Za-z0-9_] so it is safe to
// interpolate as a Cypher label or relationship type (neither can be
// parameterized in Cypher/openCypher without APOC, which Memgraph doesn't
// ship). Anything else in the string is dropped, not escaped, since these
// values are only ever used as identifiers, never as data.
func sanitizeIdentifier(s string) string {
	out := identRe.ReplaceAllString(s, "")
	if out == "" {
		return "Unknown"
	}
	if out[0] >= '0' && out[0] <= '9' {
		out = "_" + out
	}
	return out
}

// aceRelType maps an ACE RightName to the relationship type used in the
// graph. GetChanges/GetChangesAll are intentionally excluded here: BloodHound
// CE does not create edges for those individually, it derives a single
// DCSync edge when a principal holds both on the same Domain object -
// handled separately in buildDCSyncEdges.
func aceRelType(rightName string) (relType string, skip bool) {
	if rightName == "GetChanges" || rightName == "GetChangesAll" {
		return "", true
	}
	return sanitizeIdentifier(rightName), false
}

// mergeNodeQuery upserts a batch of fully-known nodes (with properties) and
// stamps them with their concrete label in addition to :Base.
func mergeNodeQuery(label string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MERGE (n:Base {objectid: row.objectid})
SET n:%s
SET n += row.props`, label)
}

// mergeStubQuery upserts a bare node referenced only as a relationship
// endpoint (an ACE principal, a ContainedBy parent, a group member, etc.)
// that may not otherwise appear in this data set (foreign-domain SID,
// well-known SID, or simply an object type not present in this export).
// It never overwrites properties on a node that already has them.
func mergeStubQuery(label string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MERGE (n:Base {objectid: row.objectid})
ON CREATE SET n.name = row.objectid, n.stub = true
SET n:%s`, label)
}

// --- Fixed-name relationship queries (batched via UNWIND) ---

const qContains = `
UNWIND $rows AS row
MATCH (parent:Base {objectid: row.parent})
MATCH (child:Base {objectid: row.child})
MERGE (parent)-[:Contains]->(child)`

const qMemberOf = `
UNWIND $rows AS row
MATCH (member:Base {objectid: row.member})
MATCH (group:Base {objectid: row.group})
MERGE (member)-[:MemberOf]->(group)`

const qGPLink = `
UNWIND $rows AS row
MATCH (gpo:Base {objectid: row.gpo})
MATCH (target:Base {objectid: row.target})
MERGE (gpo)-[r:GPLink]->(target)
SET r.enforced = row.enforced`

const qAllowedToDelegate = `
UNWIND $rows AS row
MATCH (src:Base {objectid: row.src})
MATCH (dst:Base {objectid: row.dst})
MERGE (src)-[:AllowedToDelegate]->(dst)`

const qAllowedToAct = `
UNWIND $rows AS row
MATCH (principal:Base {objectid: row.principal})
MATCH (computer:Base {objectid: row.computer})
MERGE (principal)-[:AllowedToAct]->(computer)`

const qHasSIDHistory = `
UNWIND $rows AS row
MATCH (src:Base {objectid: row.src})
MATCH (dst:Base {objectid: row.dst})
MERGE (src)-[:HasSIDHistory]->(dst)`

const qHasSession = `
UNWIND $rows AS row
MATCH (computer:Base {objectid: row.computer})
MATCH (user:Base {objectid: row.user})
MERGE (computer)-[:HasSession]->(user)`

const qSQLAdmin = `
UNWIND $rows AS row
MATCH (user:Base {objectid: row.user})
MATCH (computer:Base {objectid: row.computer})
MERGE (user)-[r:SQLAdmin]->(computer)
SET r.port = row.port`

const qDumpSMSAPassword = `
UNWIND $rows AS row
MATCH (computer:Base {objectid: row.computer})
MATCH (target:Base {objectid: row.target})
MERGE (computer)-[:DumpSMSAPassword]->(target)`

const qTrustedBy = `
UNWIND $rows AS row
MATCH (src:Base {objectid: row.src})
MATCH (dst:Base {objectid: row.dst})
MERGE (src)-[r:TrustedBy]->(dst)
SET r.trusttype = row.trusttype, r.transitive = row.transitive, r.sidfiltering = row.sidfiltering`

const qDCSync = `
UNWIND $rows AS row
MATCH (principal:Base {objectid: row.principal})
MATCH (domain:Base {objectid: row.domain})
MERGE (principal)-[:DCSync]->(domain)`

// gpoRightEdgeQuery builds the (principal)-[:relType]->(computer) query for
// the GPO-derived local-group cross product (AdminTo/CanRDP/ExecuteDCOM/
// CanPSRemote). relType is one of a fixed internal set, never user input.
func gpoRightEdgeQuery(relType string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MATCH (principal:Base {objectid: row.principal})
MATCH (computer:Base {objectid: row.computer})
MERGE (principal)-[:%s]->(computer)`, relType)
}

// aceEdgeQuery builds the (principal)-[:relType {isinherited}]->(object)
// query for one ACE right name. relType has already been through
// sanitizeIdentifier.
func aceEdgeQuery(relType string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MATCH (principal:Base {objectid: row.principal})
MATCH (object:Base {objectid: row.object})
MERGE (principal)-[r:%s]->(object)
SET r.isinherited = row.isinherited`, relType)
}

// indexStatements are run once at startup. Memgraph accepts CREATE INDEX ON
// :Label(property) and no-ops if the index already exists, so this is safe
// to run on every startup.
var indexStatements = []string{
	"CREATE INDEX ON :Base(objectid)",
	"CREATE INDEX ON :User(objectid)",
	"CREATE INDEX ON :Computer(objectid)",
	"CREATE INDEX ON :Group(objectid)",
	"CREATE INDEX ON :Domain(objectid)",
	"CREATE INDEX ON :OU(objectid)",
	"CREATE INDEX ON :GPO(objectid)",
	"CREATE INDEX ON :Container(objectid)",
	"CREATE INDEX ON :EnterpriseCA(objectid)",
	"CREATE INDEX ON :RootCA(objectid)",
	"CREATE INDEX ON :AIACA(objectid)",
	"CREATE INDEX ON :NTAuthStore(objectid)",
	"CREATE INDEX ON :CertTemplate(objectid)",
}
