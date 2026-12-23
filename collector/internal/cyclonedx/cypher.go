// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package cyclonedx

import (
	"fmt"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type kind int

const (
	kindSchema kind = iota // DDL: must run outside an explicit transaction
	kindData               // runs inside the single import transaction
)

// Stmt is one parameterised Cypher statement. The Memgraph sink sends it as-is
// over Bolt; the file sink inlines the parameters as literals.
type Stmt struct {
	Kind   kind
	Query  string
	Params map[string]any
}

// Graph shape:
//   (:Device {id})-[:HAS_ROOT]->(:RootComponent {id})-[:CONTAINS]->(:Component {id=purl})
//   (:Component)-[:DEPENDS_ON {root_id}]->(:Component)
// Component nodes are shared by canonical purl across assets. Everything that
// is per-import (CONTAINS context, DEPENDS_ON) hangs off the root or carries
// root_id, and every edge written by an import is stamped with `gen`.
// Replace semantics: after upserting, edges of this root with an older `gen`
// are swept, and components left without any CONTAINS edge are deleted.

var schemaStmts = []string{
	// SYFT / SBOMS
	"CREATE INDEX ON :Device(id)",
	"CREATE INDEX ON :RootComponent(id)",
	"CREATE INDEX ON :Component(id)",
	"CREATE CONSTRAINT ON (n:Device) ASSERT n.id IS UNIQUE",
	"CREATE CONSTRAINT ON (n:RootComponent) ASSERT n.id IS UNIQUE",
	"CREATE CONSTRAINT ON (n:Component) ASSERT n.id IS UNIQUE",
}

const (
	qRoot = `
MATCH (d:Device {id: $device_id})
SET d.updated_at = $now
MERGE (r:RootComponent {id: $root_id})
SET r = $root
MERGE (d)-[:HAS_ROOT]->(r)`

	qComponents = `
UNWIND $rows AS row
MERGE (c:Component {id: row.id})
SET c += row.props, c.stub = false`

	// Stubs never overwrite a node that already exists.
	qStubs = `
UNWIND $rows AS row
MERGE (c:Component {id: row.id})
ON CREATE SET c += row.props, c.stub = true`

	qContains = `
MATCH (r:RootComponent {id: $root_id})
UNWIND $rows AS row
MATCH (c:Component {id: row.id})
MERGE (r)-[e:CONTAINS]->(c)
SET e += row.props, e.gen = $gen`

	qDepends = `
UNWIND $rows AS row
MATCH (a:Component {id: row.src})
MATCH (b:Component {id: row.dst})
MERGE (a)-[e:DEPENDS_ON {root_id: $root_id}]->(b)
SET e.gen = $gen`

	qRootDepends = `
MATCH (r:RootComponent {id: $root_id})
UNWIND $rows AS row
MATCH (b:Component {id: row.dst})
MERGE (r)-[e:DEPENDS_ON {root_id: $root_id}]->(b)
SET e.gen = $gen`

	qSweepDeps = `
MATCH (:RootComponent {id: $root_id})-[:CONTAINS]->(:Component)-[e:DEPENDS_ON {root_id: $root_id}]->(:Component)
WHERE e.gen <> $gen
DELETE e`

	qSweepRootDeps = `
MATCH (:RootComponent {id: $root_id})-[e:DEPENDS_ON]->(:Component)
WHERE e.gen <> $gen
DELETE e`

	// refs counts every incoming CONTAINS edge, including the stale one being
	// removed, so refs = 1 means no other root references the component.
	qSweepContains = `
MATCH (:RootComponent {id: $root_id})-[e:CONTAINS]->(c:Component)
WHERE e.gen <> $gen
MATCH (c)<-[x:CONTAINS]-()
WITH e, c, count(x) AS refs
DELETE e
WITH c, refs
WHERE refs = 1
DETACH DELETE c`
)

type Plan struct {
	DeviceID string
	RootID   string
	Root     map[string]any
	Now      string
	Gen      int64
	Batch    int
}

func (p *Plan) data(q string, rows []any) Stmt {
	params := map[string]any{"root_id": p.RootID, "gen": p.Gen}
	if rows != nil {
		params["rows"] = rows
	}
	return Stmt{Kind: kindData, Query: q, Params: params}
}

// statements yields the full ordered statement stream. Order matters: schema,
// root, nodes, edges, then the sweeps that implement replace semantics.
func (p *Plan) Statements(full []any, stubs []any, contains []any, depRows []any, rootDepRows []any) iter.Seq[Stmt] {
	return func(yield func(Stmt) bool) {
		for _, q := range schemaStmts {
			if !yield(Stmt{Kind: kindSchema, Query: q}) {
				return
			}
		}
		if !yield(Stmt{Kind: kindData, Query: qRoot, Params: map[string]any{
			"device_id": p.DeviceID,
			"now":       p.Now,
			"root_id":   p.RootID,
			"root":      p.Root,
		}}) {
			return
		}

		for _, step := range []struct {
			q    string
			rows []any
		}{
			{qComponents, full},
			{qStubs, stubs},
			{qContains, contains},
			{qDepends, depRows},
			{qRootDepends, rootDepRows},
		} {
			for c := range chunks(step.rows, p.Batch) {
				if !yield(p.data(step.q, c)) {
					return
				}
			}
		}
		for _, q := range []string{qSweepDeps, qSweepRootDeps, qSweepContains} {
			if !yield(p.data(q, nil)) {
				return
			}
		}
	}
}

func chunks[T any](s []T, n int) iter.Seq[[]T] {
	return func(yield func([]T) bool) {
		for i := 0; i < len(s); i += n {
			if !yield(s[i:min(i+n, len(s))]) {
				return
			}
		}
	}
}

// ---- .cypherl rendering ----------------------------------------------------

var paramRe = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)

// renderStmt produces one self-contained, single-line, ';'-terminated
// statement, suitable for `mgconsole < file.cypherl`.
func renderStmt(st Stmt) (string, error) {
	q := strings.Join(strings.Fields(st.Query), " ")
	var rerr error
	out := paramRe.ReplaceAllStringFunc(q, func(m string) string {
		v, ok := st.Params[m[1:]]
		if !ok {
			rerr = fmt.Errorf("statement references %s but no such parameter", m)
			return m
		}
		var sb strings.Builder
		if err := writeLiteral(&sb, v); err != nil {
			rerr = err
		}
		return sb.String()
	})
	if rerr != nil {
		return "", rerr
	}
	return out + ";", nil
}

func writeLiteral(sb *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		sb.WriteString("null")
	case string:
		writeString(sb, x)
	case bool:
		sb.WriteString(strconv.FormatBool(x))
	case int:
		sb.WriteString(strconv.Itoa(x))
	case int64:
		sb.WriteString(strconv.FormatInt(x, 10))
	case []any:
		sb.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				sb.WriteString(", ")
			}
			if err := writeLiteral(sb, e); err != nil {
				return err
			}
		}
		sb.WriteByte(']')
	case map[string]any:
		sb.WriteByte('{')
		for i, k := range slices.Sorted(maps.Keys(x)) {
			if i > 0 {
				sb.WriteString(", ")
			}
			// Always backtick-quote: immune to keyword/odd-character keys.
			sb.WriteByte('`')
			sb.WriteString(strings.ReplaceAll(k, "`", "``"))
			sb.WriteString("`: ")
			if err := writeLiteral(sb, x[k]); err != nil {
				return err
			}
		}
		sb.WriteByte('}')
	default:
		return fmt.Errorf("cannot render %T as a Cypher literal", v)
	}
	return nil
}

// writeString emits a double-quoted Cypher string. Control characters and ';'
// are \u-escaped so the output stays on one line and survives naive
// statement splitters.
func writeString(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || r == ';':
			fmt.Fprintf(sb, `\u%04x`, r)
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
}

func brief(st Stmt) string {
	q := strings.Join(strings.Fields(st.Query), " ")
	if len(q) > 80 {
		q = q[:80] + "..."
	}
	return q
}
