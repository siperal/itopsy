// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Attack paths from one AD principal to up to three targets (server-side).
// Shared by the Identity path finder and the MCP shortest_paths tool.
import { isMock, readGraph, readMock } from "./db";
import type { BaseEdge, GraphPayload } from "./graph";
import { ATTACK_EDGES } from "./query";

export const MAX_TARGETS = 3;
export const MAX_HOPS = 12;

/**
 * Binds s (the source) and t (each target), then the shortest path between
 * them. Names match exactly or without the @DOMAIN suffix, case-insensitive.
 * Without targets: the Domain Admins groups (RID 512).
 */
export const PATHS_MATCH = `
  MATCH (s) WHERE (s:User OR s:Computer OR s:Group OR s:AZUser OR s:AZGroup OR s:AZServicePrincipal OR s:AWSIAMUser OR s:AWSIAMRole)
    AND (toUpper(s.name) = toUpper($source) OR toUpper(s.name) STARTS WITH toUpper($source) + '@')
  WITH s LIMIT 1
  MATCH (t) WHERE t <> s AND CASE WHEN $targets IS NULL
                  THEN t:Group AND t.objectid ENDS WITH '-512'
                  ELSE any(x IN $targets WHERE toUpper(t.name) = toUpper(x) OR toUpper(t.name) STARTS WITH toUpper(x) + '@') END
  WITH s, t LIMIT ${MAX_TARGETS}
  MATCH p = (s)-[:${ATTACK_EDGES} *BFS ..${MAX_HOPS}]->(t)`;

export interface PathParams {
  source: string;
  targets: string[] | null;
}

/** Trims and validates; throws a user-facing Error on bad input. */
export function pathParams(source: string | null | undefined, targets: (string | null | undefined)[] = []): PathParams {
  const s = (source ?? "").trim();
  if (!s || s.length > 300) throw new PathInputError("source must be 1-300 characters");
  const ts = targets.map((x) => (x ?? "").trim()).filter(Boolean);
  if (ts.length > MAX_TARGETS) throw new PathInputError(`at most ${MAX_TARGETS} targets`);
  if (ts.some((x) => x.length > 300)) throw new PathInputError("target names are at most 300 characters");
  return { source: s, targets: ts.length ? ts : null };
}

export class PathInputError extends Error {}

/** The paths as a graph, for the Identity view. */
export async function findPaths(p: PathParams): Promise<GraphPayload> {
  if (isMock()) return mockPaths(p);
  return readGraph(`${PATHS_MATCH}\n  RETURN p LIMIT 10`, { source: p.source, targets: p.targets });
}

// ---------------------------------------------------------------------------
// Demo mode: breadth-first search over the bundled identity graph.

type MockNode = { id: number; kind: string; name?: string; label?: string; objectid?: string };

const ATTACK = new Set(ATTACK_EDGES.split("|"));
const nameMatches = (n: MockNode, x: string) => {
  const name = String(n.name ?? n.label ?? "").toUpperCase();
  const q = x.toUpperCase();
  return name === q || name.startsWith(q + "@");
};

async function mockPaths(p: PathParams): Promise<GraphPayload> {
  const g = await readMock<{ nodes: MockNode[]; edges: BaseEdge[] }>("identity");
  const source = g.nodes.find((n) => ["wuser", "wcomputer", "wgroup"].includes(n.kind) && nameMatches(n, p.source));
  if (!source) return { nodes: [], edges: [] };
  const targets = g.nodes
    .filter((n) => n.id !== source.id && (p.targets ? p.targets.some((x) => nameMatches(n, x)) : n.kind === "wgroup" && String(n.objectid ?? "").endsWith("-512")))
    .slice(0, MAX_TARGETS);

  const out = new Map<number, BaseEdge[]>();
  for (const e of g.edges) {
    if (!e.label || !ATTACK.has(e.label)) continue;
    if (!out.has(e.start)) out.set(e.start, []);
    out.get(e.start)!.push(e);
  }
  // Shortest path tree from the source, up to MAX_HOPS.
  const via = new Map<number, BaseEdge | null>([[source.id, null]]);
  let frontier = [source.id];
  for (let hop = 0; hop < MAX_HOPS && frontier.length; hop++) {
    const next: number[] = [];
    for (const id of frontier)
      for (const e of out.get(id) ?? [])
        if (!via.has(e.end)) {
          via.set(e.end, e);
          next.push(e.end);
        }
    frontier = next;
  }
  const nodes = new Set<number>();
  const edges = new Map<number, BaseEdge>();
  for (const t of targets) {
    if (!via.has(t.id)) continue;
    nodes.add(t.id);
    for (let e = via.get(t.id); e; e = via.get(e.start)) {
      edges.set(e.id, e);
      nodes.add(e.start);
    }
  }
  return { nodes: g.nodes.filter((n) => nodes.has(n.id)) as unknown as GraphPayload["nodes"], edges: [...edges.values()] };
}
