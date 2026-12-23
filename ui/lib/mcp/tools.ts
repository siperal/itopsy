// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Server-side: the read-only operations behind the MCP server. Plain async
// functions over the same dataset, findings and Cypher the UI uses, so they
// can also serve the assistant later. Mock mode is supported where the demo
// data allows; live-only tools say so.
import neo4j from "neo4j-driver";
import { driver, isMock, readMock, readRows, toPlain } from "../db";
import { loadDataset } from "../dataset";
import { computeFindings, SEVERITY_ORDER, type Finding } from "../findings";
import type { GraphPayload } from "../graph";
import { hubConfigured, hubFetch } from "../hub";
import type { Lang } from "../i18n/lang";
import { isIdentityAnalysis, type IdentityInBuiltAnalysis } from "../identity";
import { PATHS_MATCH, pathParams } from "../paths";
import { runIdentityAnalysis } from "../query";
import { guardCypher } from "./cypherGuard";

/** Thrown for a problem the caller can fix; its message goes back to the client. */
export class ToolError extends Error {}

// ---------------------------------------------------------------------------
// Output shaping. Text in the graph comes from scanned systems and AD
// attributes anyone in the domain may set: it is capped, and clients are told
// to treat it as data (see UNTRUSTED_NOTE in server.ts).

const NOISY = /^(hash_|sha|md5|certchain|certthumbprints?|aces|bom_refs|props$|interfaces$)/i;
const MAX_TEXT = 200;

export function cleanText(v: unknown): string {
  const s = String(v ?? "").replace(/\s+/g, " ").trim();
  return s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT)}… [truncated]` : s;
}

function cleanValue(v: unknown, depth = 0): unknown {
  if (typeof v === "string") return cleanText(v);
  if (Array.isArray(v)) {
    const items = v.slice(0, 20).map((x) => cleanValue(x, depth + 1));
    return v.length > 20 ? [...items, `… ${v.length - 20} more`] : items;
  }
  if (v && typeof v === "object" && depth < 2) {
    const o: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) o[k] = cleanValue(x, depth + 1);
    return o;
  }
  return v;
}

export function compactProps(props: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(props)) {
    if (NOISY.test(k) || v === null || v === undefined || v === "") continue;
    out[k] = cleanValue(v);
  }
  return out;
}

const NAME_PROPS = ["name", "hostname", "address", "product", "purl", "cidr", "id", "objectid"];
function displayName(props: Record<string, unknown>): string {
  for (const k of NAME_PROPS) if (props[k] !== undefined && props[k] !== "") return cleanText(props[k]);
  return "?";
}

// ---------------------------------------------------------------------------
// Nodes. A ref is Memgraph's internal id ("123"), or "<mock file>:<id>" in demo
// mode. Refs are valid while the graph is not rebuilt: look nodes up again
// rather than storing refs.

export interface NodeSummary {
  ref: string;
  labels: string[];
  name: string;
  props?: Record<string, unknown>;
}

const MOCK_GRAPHS = ["infra", "identity", "bom", "compliance"] as const;
type MockNode = { id: number; label: string; kind: string } & Record<string, unknown>;

async function mockGraph(name: string) {
  return readMock<{ nodes: MockNode[]; edges: GraphPayload["edges"] }>(name);
}

function parseRef(ref: string): number {
  if (!/^\d{1,15}$/.test(ref)) throw new ToolError(`invalid node ref "${ref}": use a ref returned by search_nodes`);
  return Number(ref);
}

export async function searchNodes(query: string, labels: string[] | undefined, limit: number): Promise<NodeSummary[]> {
  const q = query.trim().toLowerCase();
  if (q.length < 2) throw new ToolError("query must be at least 2 characters");
  if (isMock()) {
    const out: NodeSummary[] = [];
    for (const m of MOCK_GRAPHS) {
      for (const n of (await mockGraph(m)).nodes) {
        if (labels?.length && !labels.some((l) => l.toLowerCase() === n.kind)) continue;
        if (String(n.label).toLowerCase().includes(q)) out.push({ ref: `${m}:${n.id}`, labels: [n.kind], name: cleanText(n.label) });
        if (out.length >= limit) return out;
      }
    }
    return out;
  }
  const rows = await readRows<{ ref: number; labels: string[]; props: Record<string, unknown> }>(
    `MATCH (n)
     WHERE ($labels IS NULL OR any(l IN labels(n) WHERE l IN $labels))
       AND any(v IN [n.name, n.id, n.hostname, n.address, n.product, n.purl, n.cidr, n.os_name, n.samaccountname, n.dnshostname]
               WHERE v IS NOT NULL AND toLower(toString(v)) CONTAINS $q)
     RETURN id(n) AS ref, labels(n) AS labels, properties(n) AS props
     LIMIT $limit`,
    { q, labels: labels?.length ? labels : null, limit: neo4j.int(limit) },
  );
  return rows.map((r) => ({ ref: String(r.ref), labels: r.labels, name: displayName(r.props) }));
}

export async function getNode(ref: string): Promise<NodeSummary> {
  if (isMock()) {
    const [file, id] = ref.split(":");
    if (!MOCK_GRAPHS.includes(file as (typeof MOCK_GRAPHS)[number])) throw new ToolError(`unknown node ref "${ref}"`);
    const n = (await mockGraph(file)).nodes.find((x) => String(x.id) === id);
    if (!n) throw new ToolError(`unknown node ref "${ref}"`);
    return { ref, labels: [n.kind], name: cleanText(n.label), props: compactProps(n) };
  }
  const rows = await readRows<{ labels: string[]; props: Record<string, unknown> }>(
    `MATCH (n) WHERE id(n) = $id RETURN labels(n) AS labels, properties(n) AS props`,
    { id: neo4j.int(parseRef(ref)) },
  );
  if (!rows.length) throw new ToolError(`unknown node ref "${ref}": it may have been removed; search again`);
  return { ref, labels: rows[0].labels, name: displayName(rows[0].props), props: compactProps(rows[0].props) };
}

export interface Neighbor {
  relationship: string;
  direction: "out" | "in";
  node: NodeSummary;
}

export async function neighbors(ref: string, types: string[] | undefined, limit: number): Promise<Neighbor[]> {
  if (isMock()) {
    const [file, id] = ref.split(":");
    if (!MOCK_GRAPHS.includes(file as (typeof MOCK_GRAPHS)[number])) throw new ToolError(`unknown node ref "${ref}"`);
    const g = await mockGraph(file);
    const self = Number(id);
    return g.edges
      .filter((e) => (e.start === self || e.end === self) && (!types?.length || types.includes(e.label ?? "")))
      .slice(0, limit)
      .map((e) => {
        const other = g.nodes.find((x) => x.id === (e.start === self ? e.end : e.start));
        return {
          relationship: e.label ?? "",
          direction: e.start === self ? "out" : "in",
          node: { ref: `${file}:${other?.id}`, labels: [other?.kind ?? "?"], name: cleanText(other?.label) },
        };
      });
  }
  const rows = await readRows<{ rel: string; out: boolean; ref: number; labels: string[]; props: Record<string, unknown> }>(
    `MATCH (n)-[r]-(m) WHERE id(n) = $id AND ($types IS NULL OR type(r) IN $types)
     RETURN type(r) AS rel, id(startNode(r)) = id(n) AS out, id(m) AS ref, labels(m) AS labels, properties(m) AS props
     LIMIT $limit`,
    { id: neo4j.int(parseRef(ref)), types: types?.length ? types : null, limit: neo4j.int(limit) },
  );
  return rows.map((r) => ({
    relationship: r.rel,
    direction: r.out ? "out" : "in",
    node: { ref: String(r.ref), labels: r.labels, name: displayName(r.props) },
  }));
}

// ---------------------------------------------------------------------------
// Inventory and findings

export async function inventorySummary() {
  const d = await loadDataset();
  return {
    source: d.source,
    generatedAt: d.generatedAt,
    counts: Object.fromEntries(Object.entries(d.counts).filter(([k]) => !["SPDXElement", "Base"].includes(k))),
    devices: d.devices.map((x) => ({ id: x.id, os: x.os, platform: x.platform, lastIngest: x.lastIngest })),
    components: d.components,
    vulnerabilities: d.vulns.length,
    exposedServices: d.services.length,
    domainAdmins: d.daMembers.length,
    warnings: d.warnings.map((w) => w.code),
  };
}

export interface FindingFilter {
  severity?: string;
  category?: string;
  layer?: string;
  limit: number;
  lang: Lang;
}

export async function listFindings(f: FindingFilter) {
  const all = computeFindings(await loadDataset(), f.lang);
  const minRank = f.severity ? SEVERITY_ORDER.indexOf(f.severity as Finding["severity"]) : SEVERITY_ORDER.length;
  const picked = all.filter(
    (x) =>
      SEVERITY_ORDER.indexOf(x.severity) <= minRank &&
      (!f.category || x.category === f.category) &&
      (!f.layer || x.layer === f.layer),
  );
  return {
    total: picked.length,
    findings: picked.slice(0, f.limit).map((x) => ({
      id: x.id,
      title: x.title,
      severity: x.severity,
      category: x.category,
      layer: x.layer,
      affectedCount: x.affected.length,
      affected: x.affected.slice(0, 10).map(cleanText),
    })),
  };
}

export async function getFinding(id: string, lang: Lang): Promise<Finding> {
  const f = computeFindings(await loadDataset(), lang).find((x) => x.id === id);
  if (!f) throw new ToolError(`no finding "${id}"; it may be resolved. Use list_findings for current ids.`);
  return { ...f, affected: f.affected.map(cleanText), evidence: f.evidence?.map(cleanText) };
}

interface HubFinding {
  id: string;
  title: string;
  severity: string;
  affected: string[];
}
interface HubDiff {
  from: { id: string; taken: string } | null;
  to: { id: string; taken: string } | null;
  new: HubFinding[];
  resolved: HubFinding[];
  changed: { before: HubFinding; after: HubFinding }[];
  unchanged: number;
}

export async function findingsDiff() {
  if (!hubConfigured()) throw new ToolError("the hub is not configured (ITOPSY_ADMIN_TOKEN), so no history is kept");
  const res = await hubFetch("/api/v1/findings/diff", { signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new ToolError(`the hub answered ${res.status}`);
  const d = (await res.json()) as HubDiff;
  const brief = (x: HubFinding) => ({ id: x.id, title: x.title, severity: x.severity, affectedCount: x.affected?.length ?? 0 });
  return {
    from: d.from,
    to: d.to,
    new: d.new.map(brief),
    resolved: d.resolved.map(brief),
    changed: d.changed.map((c) => ({ ...brief(c.after), severityBefore: c.before.severity, affectedBefore: c.before.affected?.length ?? 0 })),
    unchanged: d.unchanged,
  };
}

// ---------------------------------------------------------------------------
// Identity

function summarizeGraph(g: GraphPayload, max = 150) {
  const nodes = g.nodes as unknown as MockNode[];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  return {
    nodeCount: nodes.length,
    edgeCount: g.edges.length,
    nodes: nodes.slice(0, max).map((n) => ({ kind: n.kind, name: cleanText(n.label) })),
    edges: g.edges.slice(0, max).map((e) => `${cleanText(byId.get(e.start)?.label)} -[${e.label}]-> ${cleanText(byId.get(e.end)?.label)}`),
    truncated: nodes.length > max || g.edges.length > max,
  };
}

export async function identityAnalysis(name: string) {
  if (!isIdentityAnalysis(name)) throw new ToolError(`unknown analysis "${name}"`);
  if (isMock()) {
    try {
      return summarizeGraph(await readMock(name));
    } catch {
      throw new ToolError(`"${name}" has no demo data; it needs a live graph`);
    }
  }
  return summarizeGraph(await runIdentityAnalysis(name as IdentityInBuiltAnalysis));
}

/**
 * Attack paths from one AD principal to up to three targets (default: Domain
 * Admins), over the edges BloodHound treats as traversable.
 */
export async function shortestPaths(source: string, targets: string[] | undefined) {
  if (isMock()) throw new ToolError("shortest_paths needs a live graph (not available in demo mode)");
  let p;
  try {
    p = pathParams(source, targets ?? []);
  } catch (err) {
    throw new ToolError(err instanceof Error ? err.message : String(err));
  }
  const rows = await readRows<{ target: string; names: string[]; rels: string[] }>(
    `${PATHS_MATCH}
     RETURN t.name AS target,
            [n IN nodes(p) | coalesce(n.name, n.objectid)] AS names,
            [r IN relationships(p) | type(r)] AS rels
     LIMIT 10`,
    { source: p.source, targets: p.targets },
  );
  return {
    source,
    paths: rows.map((r) => ({
      target: cleanText(r.target),
      hops: r.rels.length,
      path: r.names.map((n, i) => (i < r.rels.length ? `${cleanText(n)} -[${r.rels[i]}]->` : cleanText(n))).join(" "),
    })),
  };
}

// ---------------------------------------------------------------------------
// Cross-layer views, from the dataset (works in demo mode too)

const norm = (s: string) => s.toLowerCase().replace(/\.$/, "");
const short = (s: string) => norm(s).split(".")[0];

export async function hostExposure(host: string) {
  const d = await loadDataset();
  const q = norm(host.trim());
  if (!q) throw new ToolError("host is empty");
  const matches = (x: string) => norm(x) === q || short(x) === short(q);

  const links = d.machineLinks.filter((l) => matches(l.computer) || l.hosts.some(matches) || l.devices.some(matches));
  const computers = new Set(links.map((l) => l.computer));
  const hosts = new Set([...links.flatMap((l) => l.hosts), ...d.services.map((s) => s.host).filter(matches)]);
  const devices = new Set([...links.flatMap((l) => l.devices), ...d.devices.map((x) => x.id).filter(matches)]);
  d.adComputers.filter((c) => matches(c.name)).forEach((c) => computers.add(c.name));
  if (!computers.size && !hosts.size && !devices.size) throw new ToolError(`no machine named "${host}" in the graph`);

  const vulns = d.vulns.filter((v) => v.devices.some((x) => devices.has(x)));
  return {
    adComputers: d.adComputers.filter((c) => computers.has(c.name)),
    scannedHosts: [...hosts],
    agentDevices: [...devices],
    services: d.services
      .filter((s) => hosts.has(s.host))
      .map((s) => ({ host: s.host, port: s.port, protocol: s.protocol, name: cleanText(s.name), product: cleanText(s.product), version: cleanText(s.version) })),
    vulnerabilities: {
      total: vulns.length,
      top: [...vulns]
        .sort((a, b) => Number(b.kev) - Number(a.kev) || b.cvss - a.cvss)
        .slice(0, 25)
        .map((v) => ({ id: v.vuln, severity: v.severity, cvss: v.cvss, kev: v.kev, epss: v.epss, component: cleanText(v.component), version: cleanText(v.version), fixedIn: cleanText(v.fixedIn) })),
    },
    domainAdminSessions: d.daSessions.filter((s) => computers.has(s.computer)).map((s) => s.user),
  };
}

export async function componentUsage(component: string) {
  const q = component.trim().toLowerCase();
  if (q.length < 2) throw new ToolError("component must be at least 2 characters");
  if (isMock()) {
    const d = await loadDataset();
    const hits = d.vulns.filter((v) => v.component.toLowerCase() === q || v.purl.toLowerCase().startsWith(q));
    const by = new Map<string, Set<string>>();
    for (const v of hits) {
      const key = `${v.component}@${v.version}`;
      by.set(key, new Set([...(by.get(key) ?? []), ...v.devices]));
    }
    return {
      note: "demo mode: only components with known vulnerabilities are listed",
      usage: [...by].map(([k, devs]) => ({ component: k, devices: [...devs] })),
    };
  }
  const rows = await readRows<{ name: string; version: string; purl: string; devices: string[] }>(
    `MATCH (d:Device)-[:HAS_ROOT]->(:RootComponent)-[:CONTAINS]->(c:Component)
     WHERE toLower(c.name) = $q OR toLower(c.purl) STARTS WITH $q
     WITH c, collect(DISTINCT d.id) AS devices
     RETURN c.name AS name, c.version AS version, c.purl AS purl, devices
     ORDER BY name, version LIMIT 100`,
    { q },
  );
  return { usage: rows.map((r) => ({ component: `${cleanText(r.name)}@${cleanText(r.version)}`, purl: cleanText(r.purl), devices: r.devices })) };
}

// ---------------------------------------------------------------------------
// Ad-hoc Cypher (admin only; see cypherGuard.ts)

const CYPHER_TIMEOUT_MS = 15_000;
const CYPHER_MAX_ROWS = 200;

export async function runCypher(query: string) {
  if (isMock()) throw new ToolError("run_cypher needs a live graph (not available in demo mode)");
  const g = guardCypher(query, CYPHER_MAX_ROWS);
  if (!g.ok) throw new ToolError(g.reason);
  const session = driver().session({ defaultAccessMode: neo4j.session.READ });
  try {
    const res = await session.executeRead((tx) => tx.run(g.query), { timeout: CYPHER_TIMEOUT_MS });
    const rows = res.records.slice(0, CYPHER_MAX_ROWS).map((r) => {
      const o: Record<string, unknown> = {};
      for (const k of r.keys) o[String(k)] = cleanValue(simplify(toPlain(r.get(k))));
      return o;
    });
    return { query: g.query, rowCount: rows.length, rows };
  } finally {
    await session.close();
  }
}

/** Nodes and relationships as plain objects (labels/type + properties). */
function simplify(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(simplify);
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    if (Array.isArray(o.labels) && o.properties) return { labels: o.labels, ...compactProps(o.properties as Record<string, unknown>) };
    if (typeof o.type === "string" && o.properties) return { type: o.type, ...compactProps(o.properties as Record<string, unknown>) };
    if (o.segments && o.start && o.end) return { path: (o.segments as { relationship: unknown }[]).map((s) => simplify(s.relationship)) };
  }
  return v;
}
