// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest } from "next/server";
import { readGraph, readMock } from "@/lib/db";
import type { GraphPayload } from "@/lib/graph";
import { linkVulnerabilities, packagePurls } from "@/lib/purl";
import { graphResponse, mergeGraphs } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

/** Adds the vulnerabilities grype found in the SBOM components with the same package URLs. */
async function withVulnerabilities(graph: GraphPayload): Promise<GraphPayload> {
  const purls = packagePurls(graph);
  if (!purls.length) return graph;
  const found = await readGraph(
    `UNWIND $purls AS purl
     MATCH (c:Component {id: purl})-[r:HAS_VULNERABILITY]->(v:Vulnerability)
     RETURN c, r, v`,
    { purls },
  );
  return linkVulnerabilities(graph, found);
}

const mockCompliance = async () => linkVulnerabilities(await readMock("compliance"), await readMock("bom"));

// SPDX view of one device (or of everything when no id is given).
export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  const id = request.nextUrl.searchParams.get("id");
  return graphResponse(mockCompliance, async () => {
    if (!id) {
      return withVulnerabilities(
        await readGraph(
          `MATCH (n:SPDXElement)-[r]->(m:SPDXElement) WHERE type(r) <> 'OTHER' RETURN n, r, m LIMIT 20000`,
        ),
      );
    }
    const p = { id };
    const [doc, contains, deps] = await Promise.all([
      readGraph(
        `MATCH (d:Device {id: $id})-[h:HAS_SPDX]->(doc:SPDXDocument)
         OPTIONAL MATCH (doc)-[r:DESCRIBES]->(root)
         RETURN d, h, doc, r, root`,
        p,
      ),
      readGraph(
        `MATCH (:Device {id: $id})-[:HAS_SPDX]->(:SPDXDocument)-[:DESCRIBES]->(root)-[r:CONTAINS]->(pkg:Package)
         RETURN root, r, pkg`,
        p,
      ),
      readGraph(
        `MATCH (:Device {id: $id})-[:HAS_SPDX]->(:SPDXDocument)-[:DESCRIBES]->(root)-[:CONTAINS]->(a:Package)-[r:DEPENDENCY_OF]->(b:Package)
         RETURN a, r, b`,
        p,
      ),
    ]);
    return withVulnerabilities(mergeGraphs(doc, contains, deps));
  });
}
