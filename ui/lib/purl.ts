// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { BaseEdge, GraphPayload } from "./graph";

/**
 * Canonical package URL, the id of Component nodes: without Syft's per-scan
 * `package-id` qualifier. Keep in step with canonPurl in
 * collector/internal/cyclonedx/cyclonedx.go.
 */
export function canonPurl(purl: string): string {
  const m = /^(pkg:[^?#]*)\?([^#]*)(#.*)?$/.exec(purl);
  if (!m) return purl;
  const kept = m[2].split("&").filter((q) => !q.startsWith("package-id="));
  return m[1] + (kept.length ? `?${kept.join("&")}` : "") + (m[3] ?? "");
}

const purlOf = (n: object): string => ("purl" in n && typeof n.purl === "string" ? canonPurl(n.purl) : "");

/** Canonical package URLs of the SPDX packages in a graph. */
export function packagePurls(graph: GraphPayload): string[] {
  return [...new Set(graph.nodes.filter((n) => n.kind === "package").map(purlOf))].filter(Boolean);
}

/**
 * Grype reports vulnerabilities on SBOM components, not on SPDX packages. Adds
 * those of `found` (components, links and vulnerabilities) to the packages with
 * the same package URL. The links are not in the database: their ids are negative.
 */
export function linkVulnerabilities(graph: GraphPayload, found: GraphPayload): GraphPayload {
  const purlById = new Map(found.nodes.filter((n) => n.kind === "bomcomp").map((n) => [n.id, purlOf(n)]));
  const byPurl = new Map<string, BaseEdge[]>();
  for (const e of found.edges) {
    const purl = e.label === "HAS_VULNERABILITY" ? purlById.get(e.start) : undefined;
    if (!purl) continue;
    if (!byPurl.has(purl)) byPurl.set(purl, []);
    byPurl.get(purl)!.push(e);
  }
  const edges: BaseEdge[] = [];
  const vulnIds = new Set<number>();
  for (const n of graph.nodes) {
    if (n.kind !== "package") continue;
    for (const e of byPurl.get(purlOf(n)) ?? []) {
      edges.push({ ...e, id: -(edges.length + 1), start: n.id });
      vulnIds.add(e.end);
    }
  }
  const present = new Set(graph.nodes.map((n) => n.id));
  return {
    nodes: [...graph.nodes, ...found.nodes.filter((n) => vulnIds.has(n.id) && !present.has(n.id))],
    edges: [...graph.edges, ...edges],
  };
}
