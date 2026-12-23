// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

// Package opengraph ingests BloodHound OpenGraph payloads: generic nodes and
// edges produced by collectors for systems Itopsy has no native connector for
// (GitHub, Okta, Jamf, databases…).
// Format: https://bloodhound.specterops.io/opengraph/developer/graph-data
//
//	{"metadata": {"source_kind": "GitHub"},
//	 "graph": {"nodes": [{"id": "…", "kinds": ["GH_User"], "properties": {…}}],
//	           "edges": [{"kind": "GH_MemberOf", "start": {"value": "…"}, "end": {"value": "…"}}]}}
//
// Graph model
//
//	(:OpenGraph:<kind>…:<source_kind> {og_id, og_kinds, og_source, lastseen, <properties>})
//	(start)-[:<edge kind> {og_source, lastseen, <properties>}]->(end)
//
// Kinds become labels unless they collide with a label Itopsy writes itself
// (User, Host, Component…): such a kind stays in og_kinds only, so imported
// data can never pass for AD objects or scan results. Edge endpoints resolve
// to OpenGraph nodes first, then to existing Active Directory objects
// (objectid, or name for name/property matching), so a collector can point
// at the directory. Like BloodHound, a re-import updates and adds; it never
// deletes.
package opengraph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
)

// Folder holds the payloads of one ingestion (opengraph/*.json).
const Folder = "opengraph"

const (
	maxKinds       = 3
	maxStringBytes = 32 << 10
	maxArrayItems  = 1000
	maxPropKeys    = 200
	batch          = 500
)

var (
	labelRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	edgeRe  = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	keyRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
)

// reservedLabels are written by Itopsy's own sources; compared case-insensitively.
var reservedLabels = set(
	"OpenGraph", "Base", "User", "Computer", "Group", "Domain", "OU", "GPO", "Container", "EnterpriseCA",
	"RootCA", "AIACA", "NTAuthStore", "CertTemplate", "IssuancePolicy", "Device", "Host", "IPAddress",
	"MACAddress", "Subnet", "Service", "Software", "OperatingSystem", "RootComponent", "Component",
	"Vulnerability", "VexStatement", "SPDXDocument", "SPDXElement", "Package", "File", "Snippet",
)

// reservedEdges are Itopsy's structural relationships and the AD edges its
// attack-path analyses traverse; compared case-insensitively.
var reservedEdges = set(
	"HAS_IP", "HAS_MAC", "IN_SUBNET", "EXPOSES", "RUNS", "RUNS_OS", "NEXT_HOP", "ASSIGNED_TO", "HAS_ROOT",
	"CONTAINS", "DEPENDS_ON", "HAS_VULNERABILITY", "HAS_SPDX", "SAME_AS",
	"MemberOf", "AdminTo", "HasSession", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns",
	"ForceChangePassword", "AddMember", "AllExtendedRights", "AddSelf", "CanRDP", "CanPSRemote",
	"ExecuteDCOM", "AllowedToDelegate", "AllowedToAct", "ReadLAPSPassword", "ReadGMSAPassword", "DCSync",
	"GetChanges", "GetChangesAll", "SQLAdmin", "HasSIDHistory", "AddKeyCredentialLink", "WriteSPN",
	"AddAllowedToAct", "GPLink", "TrustedBy", "DumpSMSAPassword", "WriteAccountRestrictions",
)

// propertiesKeptByImporter may not be set by a payload.
var reservedProps = set("og_id", "og_kinds", "og_source", "lastseen", "objectid", "reconcile")

// Uppercased on ingest, as BloodHound does, so names match AD objects.
var upperProps = set("name", "operatingsystem", "distinguishedname", "environmentid")

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, s := range v {
		m[strings.ToLower(s)] = true
	}
	return m
}

// ---------------------------------------------------------------------------
// Parsing

type Payload struct {
	Metadata *struct {
		SourceKind *string `json:"source_kind"`
	} `json:"metadata"`
	Graph struct {
		Nodes []Node `json:"nodes"`
		Edges []Edge `json:"edges"`
	} `json:"graph"`
}

type Node struct {
	ID         string         `json:"id"`
	Kinds      []string       `json:"kinds"`
	Properties map[string]any `json:"properties"`
}

type Edge struct {
	Kind       string         `json:"kind"`
	Start      Endpoint       `json:"start"`
	End        Endpoint       `json:"end"`
	Properties map[string]any `json:"properties"`
}

type Endpoint struct {
	MatchBy          string    `json:"match_by"`
	Value            string    `json:"value"`
	Kind             string    `json:"kind"`
	PropertyMatchers []Matcher `json:"property_matchers"`
}

type Matcher struct {
	Key      string `json:"key"`
	Operator string `json:"operator"`
	Value    any    `json:"value"`
}

// Parse reads one payload. It checks the structure; content problems (a bad
// kind, a nested property) are skipped and reported by Ingest, as warnings.
func Parse(raw []byte) (*Payload, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var p Payload
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("opengraph: %w", err)
	}
	var probe struct {
		Graph json.RawMessage `json:"graph"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil || len(probe.Graph) == 0 || string(probe.Graph) == "null" {
		return nil, errors.New("opengraph: no \"graph\" object (expected {\"graph\": {\"nodes\": [...], \"edges\": [...]}})")
	}
	return &p, nil
}

// Stats is what one ingestion did.
type Stats struct {
	Nodes, Edges, SkippedNodes, SkippedEdges, Unresolved int
	Warnings                                             []string
}

func (s Stats) String() string {
	out := fmt.Sprintf("nodes=%d edges=%d", s.Nodes, s.Edges)
	if n := s.SkippedNodes + s.SkippedEdges; n > 0 {
		out += fmt.Sprintf(" skipped=%d", n)
	}
	if s.Unresolved > 0 {
		out += fmt.Sprintf(" unresolved=%d", s.Unresolved)
	}
	return out
}

func (s *Stats) warn(format string, a ...any) {
	if len(s.Warnings) < 50 {
		s.Warnings = append(s.Warnings, fmt.Sprintf(format, a...))
	}
}

// cleanProps keeps what Memgraph and OpenGraph both accept: strings, numbers,
// booleans and homogeneous arrays of them.
func cleanProps(in map[string]any, st *Stats, where string) map[string]any {
	out := map[string]any{}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= maxPropKeys {
			st.warn("%s: more than %d properties, rest dropped", where, maxPropKeys)
			break
		}
		lk := strings.ToLower(k)
		if !keyRe.MatchString(k) || reservedProps[lk] {
			st.warn("%s: property %q dropped (reserved or invalid name)", where, k)
			continue
		}
		v, ok := cleanValue(in[k])
		if !ok {
			if in[k] != nil {
				st.warn("%s: property %q dropped (objects and mixed arrays are not allowed)", where, k)
			}
			continue
		}
		if s, isStr := v.(string); isStr && upperProps[lk] {
			v = strings.ToUpper(s)
		}
		out[k] = v
	}
	return out
}

func cleanValue(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		if len(x) > maxStringBytes {
			x = x[:maxStringBytes]
		}
		return x, true
	case bool:
		return x, true
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i, true
		}
		f, err := x.Float64()
		return f, err == nil
	case []any:
		if len(x) > maxArrayItems {
			x = x[:maxArrayItems]
		}
		return cleanArray(x)
	}
	return nil, false
}

func cleanArray(x []any) (any, bool) {
	if len(x) == 0 {
		return []string{}, true
	}
	switch x[0].(type) {
	case string:
		out := make([]string, 0, len(x))
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case bool:
		out := make([]bool, 0, len(x))
		for _, e := range x {
			b, ok := e.(bool)
			if !ok {
				return nil, false
			}
			out = append(out, b)
		}
		return out, true
	case json.Number:
		ints := make([]int64, 0, len(x))
		floats := make([]float64, 0, len(x))
		allInt := true
		for _, e := range x {
			n, ok := e.(json.Number)
			if !ok {
				return nil, false
			}
			f, err := n.Float64()
			if err != nil {
				return nil, false
			}
			floats = append(floats, f)
			if i, err := n.Int64(); err == nil && allInt {
				ints = append(ints, i)
			} else {
				allInt = false
			}
		}
		if allInt {
			return ints, true
		}
		return floats, true
	}
	return nil, false
}

// validKind reports whether a node kind may become a label.
func validKind(k string) bool {
	return labelRe.MatchString(k) && !strings.HasPrefix(strings.ToLower(k), "tag_") && !reservedLabels[strings.ToLower(k)]
}

// ---------------------------------------------------------------------------
// Graph

const indexQuery = "CREATE INDEX ON :OpenGraph(og_id)"

func upsertNodesQuery(labels []string) string {
	q := `
UNWIND $rows AS row
MERGE (n:OpenGraph {og_id: row.id})
SET n += row.props, n.og_kinds = row.kinds, n.og_source = $source, n.lastseen = $now`
	if len(labels) > 0 {
		q += "\nSET n:`" + strings.Join(labels, "`:`") + "`"
	}
	return q
}

// Endpoints by id: an OpenGraph node, else an AD object with that objectid.
const resolveIDsQuery = `
UNWIND $ids AS v
OPTIONAL MATCH (a:OpenGraph {og_id: v})
OPTIONAL MATCH (b:Base {objectid: toUpper(v)})
WITH v, coalesce(a, b) AS n
WHERE n IS NOT NULL
RETURN v, id(n) AS ref, labels(n) AS labels, coalesce(n.og_kinds, []) AS kinds`

// Endpoints by properties: exactly one OpenGraph node or AD object.
const resolvePropsQuery = `
MATCH (n) WHERE (n:OpenGraph OR n:Base)
  AND ($kind IS NULL OR $kind IN labels(n) OR $kind IN coalesce(n.og_kinds, []))
  AND all(m IN $matchers WHERE properties(n)[m.key] = m.value)
RETURN id(n) AS ref LIMIT 2`

func edgesQuery(kind string) string {
	return fmt.Sprintf(`
UNWIND $rows AS row
MATCH (s) WHERE id(s) = row.s
MATCH (e) WHERE id(e) = row.e
MERGE (s)-[r:%s]->(e)
SET r += row.props, r.og_source = $source, r.lastseen = $now`, "`"+kind+"`")
}

// Ingest loads dir/opengraph/*.json. Nodes of every file are written before
// any edge, so an edge may point to a node in another file.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext) (Stats, error) {
	var st Stats
	if session == nil {
		return st, errors.New("opengraph: graph db session required")
	}
	files, err := filepath.Glob(filepath.Join(dir, Folder, "*.json"))
	if err != nil {
		return st, err
	}
	if len(files) == 0 {
		return st, os.ErrNotExist
	}
	sort.Strings(files)
	payloads := make([]*Payload, 0, len(files))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return st, err
		}
		p, err := Parse(raw)
		if err != nil {
			return st, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		payloads = append(payloads, p)
	}
	run := func(q string, params map[string]any) error {
		_, err := session.ExecuteWrite(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
			r, err := tx.Run(ctx, q, params)
			if err != nil {
				return nil, err
			}
			return r.Consume(ctx)
		})
		return err
	}
	// Auto-commit: Memgraph refuses DDL inside an explicit transaction.
	if res, err := session.Run(ctx, indexQuery, nil); err != nil {
		slog.Warn("opengraph index", "error", err)
	} else if _, err := res.Consume(ctx); err != nil {
		slog.Warn("opengraph index", "error", err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	for _, p := range payloads {
		source := sourceKind(p, &st)
		if err := writeNodes(p, source, now, run, &st); err != nil {
			return st, err
		}
	}
	for _, p := range payloads {
		source := sourceKind(p, &st)
		if err := writeEdges(ctx, session, p, source, now, run, &st); err != nil {
			return st, err
		}
	}
	for _, w := range st.Warnings {
		slog.Warn("opengraph", "warning", w)
	}
	slog.Info("opengraph ingested", "stats", st.String())
	return st, nil
}

func sourceKind(p *Payload, st *Stats) string {
	if p.Metadata == nil || p.Metadata.SourceKind == nil {
		return ""
	}
	s := strings.TrimSpace(*p.Metadata.SourceKind)
	if s != "" && !validKind(s) {
		st.warn("source_kind %q is not a valid label, kept as a property only", s)
	}
	return s
}

func writeNodes(p *Payload, source, now string, run func(string, map[string]any) error, st *Stats) error {
	groups := map[string][]any{}
	labelsOf := map[string][]string{}
	for i, n := range p.Graph.Nodes {
		id := strings.TrimSpace(n.ID)
		if id == "" || len(id) > 1024 {
			st.SkippedNodes++
			st.warn("node %d: missing or too long id", i)
			continue
		}
		var labels []string
		kinds := []string{}
		for j, k := range n.Kinds {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			if strings.HasPrefix(strings.ToLower(k), "tag_") {
				st.warn("node %q: reserved kind %q dropped", id, k)
				continue
			}
			kinds = append(kinds, k)
			if j >= maxKinds {
				st.warn("node %q: more than %d kinds, %q kept as a property only", id, maxKinds, k)
				continue
			}
			if validKind(k) {
				labels = append(labels, k)
			} else {
				st.warn("node %q: kind %q kept as a property only (invalid or used by Itopsy)", id, k)
			}
		}
		if source != "" && validKind(source) {
			labels = append(labels, source)
		}
		sort.Strings(labels)
		labels = dedupe(labels)
		key := strings.Join(labels, ":")
		labelsOf[key] = labels
		groups[key] = append(groups[key], map[string]any{
			"id": id, "kinds": kinds, "props": cleanProps(n.Properties, st, "node "+truncate(id, 80)),
		})
		st.Nodes++
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rows := groups[k]
		q := upsertNodesQuery(labelsOf[k])
		for i := 0; i < len(rows); i += batch {
			if err := run(q, map[string]any{"rows": rows[i:min(i+batch, len(rows))], "source": nilIfEmpty(source), "now": now}); err != nil {
				return err
			}
		}
	}
	return nil
}

type resolved struct {
	ref    int64
	labels []string
}

func (r resolved) hasKind(k string) bool {
	for _, l := range r.labels {
		if l == k {
			return true
		}
	}
	return false
}

func writeEdges(ctx context.Context, session neo4j.SessionWithContext, p *Payload, source, now string,
	run func(string, map[string]any) error, st *Stats) error {
	// Resolve every id endpoint in batches.
	var ids []string
	seen := map[string]bool{}
	for _, e := range p.Graph.Edges {
		for _, ep := range []Endpoint{e.Start, e.End} {
			if mode(ep) == "id" && ep.Value != "" && !seen[ep.Value] {
				seen[ep.Value] = true
				ids = append(ids, ep.Value)
			}
		}
	}
	byID := map[string]resolved{}
	for i := 0; i < len(ids); i += batch {
		res, err := session.ExecuteRead(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
			r, err := tx.Run(ctx, resolveIDsQuery, map[string]any{"ids": ids[i:min(i+batch, len(ids))]})
			if err != nil {
				return nil, err
			}
			return r.Collect(ctx)
		})
		if err != nil {
			return err
		}
		for _, rec := range res.([]*neo4j.Record) {
			v, _ := rec.Get("v")
			ref, _ := rec.Get("ref")
			labels, _ := rec.Get("labels")
			kinds, _ := rec.Get("kinds")
			r := resolved{ref: ref.(int64)}
			for _, l := range append(labels.([]any), kinds.([]any)...) {
				if s, ok := l.(string); ok {
					r.labels = append(r.labels, s)
				}
			}
			byID[v.(string)] = r
		}
	}
	propCache := map[string]*resolved{}
	resolve := func(ep Endpoint) (*resolved, error) {
		switch mode(ep) {
		case "id":
			r, ok := byID[ep.Value]
			if !ok || (ep.Kind != "" && !r.hasKind(ep.Kind)) {
				return nil, nil
			}
			return &r, nil
		case "property":
			matchers := make([]any, 0, len(ep.PropertyMatchers)+1)
			if ep.MatchBy == "name" {
				matchers = append(matchers, map[string]any{"key": "name", "value": strings.ToUpper(ep.Value)})
			}
			for _, m := range ep.PropertyMatchers {
				v, ok := cleanValue(m.Value)
				if !ok || m.Key == "" || (m.Operator != "" && m.Operator != "equals") {
					return nil, nil
				}
				if s, isStr := v.(string); isStr && upperProps[strings.ToLower(m.Key)] {
					v = strings.ToUpper(s)
				}
				matchers = append(matchers, map[string]any{"key": m.Key, "value": v})
			}
			if len(matchers) == 0 {
				return nil, nil
			}
			ck, _ := json.Marshal([]any{ep.Kind, matchers})
			if r, ok := propCache[string(ck)]; ok {
				return r, nil
			}
			res, err := session.ExecuteRead(ctx, func(tx neo4j.ManagedTransaction) (any, error) {
				r, err := tx.Run(ctx, resolvePropsQuery, map[string]any{"kind": nilIfEmpty(ep.Kind), "matchers": matchers})
				if err != nil {
					return nil, err
				}
				return r.Collect(ctx)
			})
			if err != nil {
				return nil, err
			}
			recs := res.([]*neo4j.Record)
			var r *resolved
			if len(recs) == 1 { // none or ambiguous: unresolved
				ref, _ := recs[0].Get("ref")
				r = &resolved{ref: ref.(int64)}
			}
			propCache[string(ck)] = r
			return r, nil
		}
		return nil, nil
	}

	groups := map[string][]any{}
	for i, e := range p.Graph.Edges {
		kind := strings.TrimSpace(e.Kind)
		if !edgeRe.MatchString(kind) || strings.HasPrefix(strings.ToLower(kind), "tag_") || reservedEdges[strings.ToLower(kind)] {
			st.SkippedEdges++
			st.warn("edge %d: kind %q refused (invalid, reserved or used by Itopsy)", i, kind)
			continue
		}
		if mode(e.Start) == "" || mode(e.End) == "" {
			st.SkippedEdges++
			st.warn("edge %d: invalid endpoint (match_by id/name need a value, property needs property_matchers)", i)
			continue
		}
		s, err := resolve(e.Start)
		if err != nil {
			return err
		}
		t, err := resolve(e.End)
		if err != nil {
			return err
		}
		if s == nil || t == nil {
			st.Unresolved++
			continue
		}
		groups[kind] = append(groups[kind], map[string]any{
			"s": s.ref, "e": t.ref, "props": cleanProps(e.Properties, st, "edge "+kind),
		})
		st.Edges++
	}
	kinds := make([]string, 0, len(groups))
	for k := range groups {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		rows := groups[k]
		for i := 0; i < len(rows); i += batch {
			if err := run(edgesQuery(k), map[string]any{"rows": rows[i:min(i+batch, len(rows))], "source": nilIfEmpty(source), "now": now}); err != nil {
				return err
			}
		}
	}
	return nil
}

// mode normalises match_by: "id", "property" (name is property matching on
// name), or "" for an invalid endpoint.
func mode(ep Endpoint) string {
	switch ep.MatchBy {
	case "", "id":
		if ep.Value != "" && len(ep.PropertyMatchers) == 0 {
			return "id"
		}
	case "name":
		if ep.Value != "" && len(ep.PropertyMatchers) == 0 {
			return "property"
		}
	case "property":
		if ep.Value == "" && len(ep.PropertyMatchers) > 0 {
			return "property"
		}
	}
	return ""
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
