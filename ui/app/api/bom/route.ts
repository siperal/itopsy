// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest } from "next/server";
import { readGraph } from "@/lib/db";
import { graphResponse, mergeGraphs } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

// SBOM of one device: root components, their dependency tree and the
// vulnerabilities grype found in it. Split in several small queries to avoid
// a cartesian product of OPTIONAL MATCHes.
export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  const id = request.nextUrl.searchParams.get("id") ?? "";
  return graphResponse("bom", async () => {
    const p = { id };
    const [roots, rootDeps, deps, vulns] = await Promise.all([
      readGraph(`MATCH (d:Device {id: $id})-[r:HAS_ROOT]->(b:RootComponent) RETURN d, r, b`, p),
      readGraph(`MATCH (:Device {id: $id})-[:HAS_ROOT]->(b:RootComponent)-[r:DEPENDS_ON]->(c:Component) RETURN b, r, c`, p),
      readGraph(
        `MATCH (:Device {id: $id})-[:HAS_ROOT]->(b:RootComponent)-[:CONTAINS]->(c:Component)
         OPTIONAL MATCH (c)-[r:DEPENDS_ON {root_id: b.id}]->(c2:Component)
         RETURN c, r, c2`,
        p,
      ),
      readGraph(
        `MATCH (:Device {id: $id})-[:HAS_ROOT]->(:RootComponent)-[:CONTAINS]->(c:Component)-[r:HAS_VULNERABILITY]->(v:Vulnerability)
         RETURN c, r, v`,
        p,
      ),
    ]);
    return mergeGraphs(roots, rootDeps, deps, vulns);
  });
}
