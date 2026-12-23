// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD

package cyclonedx

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"siperal.com/itopsy/collector/pkg/cyclonedx"
	"siperal.com/itopsy/collector/pkg/host"
)

// gnode is one shared :Component node plus the per-root context that lands on
// the (RootComponent)-[:CONTAINS]->(Component) edge.
type gnode struct {
	id     string
	stub   bool
	props  map[string]any // intrinsic: name, version, purl, cpe, hashes, ...
	cprops map[string]any // CycloneDX properties (locations etc.): per-root context
	refs   []any          // bom-refs this node had in this BOM
	parent string         // bom-ref of the nesting parent, if any
}

func (n *gnode) edgeProps() map[string]any {
	m := map[string]any{}
	if len(n.refs) > 0 {
		m["bom_refs"] = n.refs
	}
	if n.parent != "" {
		m["parent"] = n.parent
	}
	if len(n.cprops) > 0 {
		m["props"] = n.cprops
	}
	return m
}

type edge struct{ src, dst string }

type graph struct {
	rootID   string
	rootRef  string
	nodes    map[string]*gnode
	refToID  map[string]string
	deps     map[edge]struct{}
	rootDeps map[string]struct{} // root -> component (dependency entry whose ref is the root bom-ref)

	stubs   int // dependency refs with no matching component
	skipped int // dependencies that target the root itself
}

func buildGraph(b *cyclonedx.BOM, rootID, rootRef string) *graph {
	slog.Debug("building graph")
	g := &graph{
		rootID:   rootID,
		rootRef:  rootRef,
		nodes:    map[string]*gnode{},
		refToID:  map[string]string{},
		deps:     map[edge]struct{}{},
		rootDeps: map[string]struct{}{},
	}
	for _, c := range b.Components {
		g.add(c, "")
	}
	// Components first, dependencies second: resolve() must see every real
	// component before it decides a ref is dangling.
	for _, d := range b.Dependencies {
		if d.Ref == "" {
			continue
		}
		src, srcRoot := g.resolve(d.Ref)
		for _, t := range d.DependsOn {
			if t == "" {
				continue
			}
			dst, dstRoot := g.resolve(t)
			switch {
			case dstRoot:
				g.skipped++
			case srcRoot:
				g.rootDeps[dst] = struct{}{}
			default:
				g.deps[edge{src, dst}] = struct{}{}
			}
		}
	}
	slog.Info("graph ready", "rootID", g.rootID, "nodes", len(g.nodes), "deps", len(g.deps)+len(g.rootDeps))
	return g
}

// add flattens nested components. Duplicate identities inside one BOM collapse
// into one node; bom_refs keeps every ref, other context is first-wins.
func (g *graph) add(c cyclonedx.Component, parent string) {
	id := g.idFor(c)
	n, ok := g.nodes[id]
	if !ok {
		n = &gnode{id: id, props: componentProps(c), cprops: map[string]any{}}
		g.nodes[id] = n
	}
	if c.BOMRef != "" {
		n.refs = append(n.refs, c.BOMRef)
		g.refToID[c.BOMRef] = id
	}
	if n.parent == "" {
		n.parent = parent
	}
	for _, p := range c.Properties {
		k := cleanKey(p.Name)
		if _, dup := n.cprops[k]; !dup {
			n.cprops[k] = p.Value
		}
	}
	for _, ch := range c.Components {
		g.add(ch, c.BOMRef)
	}
}

// idFor returns the global identity of a component: its canonical purl.
// Components without a purl cannot be shared across devices, so they are
// scoped to the root.
func (g *graph) idFor(c cyclonedx.Component) string {
	if c.PURL != "" {
		return canonPurl(c.PURL)
	}
	local := c.BOMRef
	if local == "" {
		local = c.Type + ":" + c.Group + "/" + c.Name + "@" + c.Version
	}
	return "local:" + g.rootID + ":" + local
}

// resolve maps a dependency ref to a node id. Order: root bom-ref, known
// bom-ref, canonical purl of an existing node, else a new stub node.
func (g *graph) resolve(ref string) (id string, isRoot bool) {
	if g.rootRef != "" && ref == g.rootRef {
		return "", true
	}
	if id, ok := g.refToID[ref]; ok {
		return id, false
	}
	canon := canonPurl(ref)
	if _, ok := g.nodes[canon]; ok {
		g.refToID[ref] = canon
		return canon, false
	}
	id = canon
	if !strings.HasPrefix(canon, "pkg:") {
		id = "local:" + g.rootID + ":" + ref
	}
	g.nodes[id] = &gnode{
		id:     id,
		stub:   true,
		props:  stubProps(canon, ref),
		cprops: map[string]any{},
		refs:   []any{ref},
	}
	g.refToID[ref] = id
	g.stubs++
	return id, false
}

func componentProps(c cyclonedx.Component) map[string]any {
	m := map[string]any{}
	set(m, "name", c.Name)
	set(m, "version", c.Version)
	set(m, "group", c.Group)
	set(m, "type", c.Type)
	set(m, "purl", canonPurl(c.PURL))
	set(m, "cpe", c.CPE)
	set(m, "description", c.Description)
	set(m, "scope", c.Scope)
	set(m, "publisher", c.Publisher)
	var lic []any
	for _, l := range c.Licenses {
		switch {
		case l.License != nil && l.License.ID != "":
			lic = append(lic, l.License.ID)
		case l.License != nil && l.License.Name != "":
			lic = append(lic, l.License.Name)
		case l.Expression != "":
			lic = append(lic, l.Expression)
		}
	}
	if len(lic) > 0 {
		m["licenses"] = lic
	}
	for _, h := range c.Hashes {
		set(m, "hash_"+hashKey(h.Alg), h.Content)
	}
	return m
}

func stubProps(canon, ref string) map[string]any {
	m := map[string]any{}
	if strings.HasPrefix(canon, "pkg:") {
		m["purl"] = canon
		name, ver := splitPurl(canon)
		set(m, "name", name)
		set(m, "version", ver)
	} else {
		m["name"] = ref
	}
	return m
}

// canonPurl drops Syft's per-scan `package-id` qualifier. It is part of
// Syft's bom-ref but not of the package identity, and would otherwise make
// the same package look different on every device.
func canonPurl(p string) string {
	if !strings.HasPrefix(p, "pkg:") {
		return p
	}
	base, frag, hasFrag := strings.Cut(p, "#")
	path, query, hasQ := strings.Cut(base, "?")
	if !hasQ {
		return p
	}
	var kept []string
	for _, kv := range strings.Split(query, "&") {
		if !strings.HasPrefix(kv, "package-id=") {
			kept = append(kept, kv)
		}
	}
	out := path
	if len(kept) > 0 {
		out += "?" + strings.Join(kept, "&")
	}
	if hasFrag {
		out += "#" + frag
	}
	return out
}

// splitPurl extracts a display name and version from a purl. For Go this
// yields the full module path, matching what Syft puts in component.name.
func splitPurl(p string) (name, version string) {
	s := strings.TrimPrefix(p, "pkg:")
	s, _, _ = strings.Cut(s, "#")
	s, _, _ = strings.Cut(s, "?")
	_, s, _ = strings.Cut(s, "/") // drop purl type
	if i := strings.LastIndex(s, "@"); i >= 0 {
		name, version = s[:i], s[i+1:]
	} else {
		name = s
	}
	return unescape(name), unescape(version)
}

func unescape(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

func set(m map[string]any, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func hashKey(alg string) string {
	return strings.ToLower(strings.ReplaceAll(alg, "-", ""))
}

// cleanKey keeps arbitrary CycloneDX property names safe as map keys in the
// exported .cypherl (no control chars, no ';').
func cleanKey(s string) string {
	if s == "" {
		return "_"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == ';' {
			return '_'
		}
		return r
	}, strings.ToValidUTF8(s, "_"))
}

// Row builders. Everything is sorted so the exported file is deterministic.

func (g *graph) componentRows() (full, stubs []any) {
	for _, id := range slices.Sorted(maps.Keys(g.nodes)) {
		n := g.nodes[id]
		row := map[string]any{"id": id, "props": n.props}
		if n.stub {
			stubs = append(stubs, row)
		} else {
			full = append(full, row)
		}
	}
	return
}

func (g *graph) containsRows() []any {
	ids := slices.Sorted(maps.Keys(g.nodes))
	rows := make([]any, 0, len(ids))
	for _, id := range ids {
		rows = append(rows, map[string]any{"id": id, "props": g.nodes[id].edgeProps()})
	}
	return rows
}

func (g *graph) depRows() []any {
	es := slices.Collect(maps.Keys(g.deps))
	slices.SortFunc(es, func(a, b edge) int {
		return cmp.Or(cmp.Compare(a.src, b.src), cmp.Compare(a.dst, b.dst))
	})
	rows := make([]any, 0, len(es))
	for _, e := range es {
		rows = append(rows, map[string]any{"src": e.src, "dst": e.dst})
	}
	return rows
}

func (g *graph) rootDepRows() []any {
	var rows []any
	for _, id := range slices.Sorted(maps.Keys(g.rootDeps)) {
		rows = append(rows, map[string]any{"dst": id})
	}
	return rows
}

// Close sinks
func produce(ctx context.Context, g *graph, p *Plan, sinks []chan Stmt) error {
	defer func() {
		for _, ch := range sinks {
			close(ch)
		}
	}()
	full, stubs := g.componentRows()
	for st := range p.Statements(full, stubs, g.containsRows(), g.depRows(), g.rootDepRows()) {
		for _, ch := range sinks {
			select {
			case ch <- st:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return nil
}

func newCyclonedxPlan(b *cyclonedx.BOM, host host.Host, now time.Time) (*graph, *Plan, []string) {
	var warns []string

	rc := b.Metadata.Component
	if rc == nil {
		rc = &cyclonedx.Component{Type: "host", Name: host.ID}
		warns = append(warns, fmt.Sprintf("metadata.component missing; synthesized host:%s", host.ID))
	}
	rtype := cmp.Or(rc.Type, "unknown")
	rname := cmp.Or(rc.Name, "unnamed")

	// Root identity for replace semantics: device + type + name.
	sum := sha256.Sum256([]byte(host.ID + "\x00" + rtype + "\x00" + rname))
	rootID := hex.EncodeToString(sum[:8])

	nowStr := now.Format(time.RFC3339)
	root := map[string]any{
		"id":          rootID,
		"device_id":   host.ID,
		"type":        rtype,
		"name":        rname,
		"bom_version": b.Version,
		"imported_at": nowStr,
	}
	set(root, "version", rc.Version)
	set(root, "bom_ref", rc.BOMRef)
	set(root, "purl", canonPurl(rc.PURL))
	set(root, "serial_number", b.SerialNumber)
	set(root, "spec_version", b.SpecVersion)
	set(root, "bom_timestamp", b.Metadata.Timestamp)
	for _, h := range rc.Hashes {
		set(root, "hash_"+hashKey(h.Alg), h.Content)
	}
	if len(rc.Properties) > 0 {
		props := map[string]any{}
		for _, pr := range rc.Properties {
			props[cleanKey(pr.Name)] = pr.Value
		}
		root["props"] = props
	}

	g := buildGraph(b, rootID, rc.BOMRef)
	if g.stubs > 0 {
		warns = append(warns, fmt.Sprintf("%d dependency refs have no matching component; created stub nodes (stub=true)", g.stubs))
	}
	if g.skipped > 0 {
		warns = append(warns, fmt.Sprintf("%d dependencies target the root itself; ignored", g.skipped))
	}

	return g, &Plan{
		DeviceID: host.ID,
		RootID:   rootID,
		Root:     root,
		Now:      nowStr,
		Gen:      now.UnixNano(),
		Batch:    batch,
	}, warns
}

// Ingest loads dir/cyclonedx.json and sinks it to dir/cyclonedx.cql and, when
// a session is given, to the graph DB. Both sinks run in parallel.
func Ingest(ctx context.Context, dir string, session neo4j.SessionWithContext, host host.Host) error {
	slog.Info("ingesting cyclonedx data")

	input := filepath.Join(dir, CYCLONEDX_INPUT)
	slog.Debug("loading BOM data from file", "input", input)
	bom, err := cyclonedx.LoadBOM(input)
	if err != nil {
		return err
	}

	g, p, warns := newCyclonedxPlan(bom, host, time.Now().UTC())
	for _, w := range warns {
		slog.Warn("cyclonedx plan warning", "warn", w)
	}

	var (
		wg             sync.WaitGroup
		fileErr, dbErr error
		sinks          []chan Stmt
	)

	fileCh := make(chan Stmt, 16)
	sinks = append(sinks, fileCh)
	wg.Go(func() { fileErr = FileSink(ctx, filepath.Join(dir, CYCLONEDX_OUTPUT), fileCh) })

	if session != nil {
		dbCh := make(chan Stmt, 16)
		sinks = append(sinks, dbCh)
		wg.Go(func() { dbErr = UploadSink(ctx, session, dbCh) })
	}

	prodErr := produce(ctx, g, p, sinks)
	wg.Wait()

	slog.Info("cyclonedx data ingested",
		"device", host.ID,
		"root", fmt.Sprintf("%s:%s", p.Root["type"], p.Root["name"]),
		"id", p.RootID,
		"components", len(g.nodes),
		"stubs", g.stubs,
		"depends_on", len(g.deps)+len(g.rootDeps))

	return errors.Join(prodErr, fileErr, dbErr)
}

// CanonPurl exposes the purl canonicalisation used for Component ids so other
// ingesters (e.g. grype) can match the same nodes.
func CanonPurl(p string) string { return canonPurl(p) }
