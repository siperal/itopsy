// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import neo4j from "neo4j-driver";
import { isMock, readGraph, readMock } from "@/lib/db";
import { GraphPayload } from "@/lib/graph";
import { serverMessages } from "@/lib/i18n/server";
import { jsonError } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

const MOCKS = ["infra", "identity", "bom", "compliance"];

// One-hop neighbourhood of a node: used by "expand" in the graph views.
export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  const rawId = request.nextUrl.searchParams.get("id");
  const id = Number(rawId);
  const limit = Math.min(Math.max(Math.trunc(Number(request.nextUrl.searchParams.get("limit"))) || 200, 1), 1000);
  if (!rawId || !Number.isSafeInteger(id)) return NextResponse.json({ error: (await serverMessages()).api.idRequired }, { status: 400 });
  try {
    if (isMock()) {
      for (const m of MOCKS) {
        const g = await readMock<GraphPayload>(m);
        if (!g.nodes.some((n) => n.id === id)) continue;
        const edges = g.edges.filter((e) => e.start === id || e.end === id).slice(0, limit);
        const ids = new Set(edges.flatMap((e) => [e.start, e.end]));
        ids.add(id);
        return NextResponse.json({ nodes: g.nodes.filter((n) => ids.has(n.id)), edges });
      }
      return NextResponse.json({ nodes: [], edges: [] });
    }
    return NextResponse.json(
      await readGraph(`MATCH (n)-[r]-(m) WHERE id(n) = $id RETURN n, r, m LIMIT $limit`, {
        id: neo4j.int(id),
        limit: neo4j.int(limit),
      }),
    );
  } catch (err) {
    return jsonError(err);
  }
}
