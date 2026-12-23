// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { isMock, readMock } from "@/lib/db";
import { GraphPayload } from "@/lib/graph";
import { isIdentityAnalysis } from "@/lib/identity";
import { runIdentityAnalysis } from "@/lib/query";
import { EMPTY_GRAPH, jsonError } from "@/lib/route";
import { ItopsyNode } from "@/lib/itopsy";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

// Analyses without a pre-computed mock file are derived from the demo graph.
async function mockAnalysis(id: string): Promise<GraphPayload> {
  try {
    return await readMock(id);
  } catch {
    const g = await readMock<{ nodes: (ItopsyNode & Record<string, unknown>)[]; edges: GraphPayload["edges"] }>("identity");
    const t = (v: unknown) => v === true || v === "true";
    const pick = g.nodes.filter((n) => {
      if (id === "asrep_roastable") return n.kind === "wuser" && t(n.dontreqpreauth);
      if (id === "unconstrained_delegation")
        return (n.kind === "wcomputer" && t(n.unconstraineddelegation)) || (n.kind === "wuser" && t(n.unconstraintdelegation));
      if (id === "privileged_pwd_never_expires") return n.kind === "wuser" && t(n.admincount) && t(n.pwdneverexpires);
      return false;
    });
    const ids = new Set(pick.map((n) => n.id));
    const edges = g.edges.filter((e) => ids.has(e.start) && e.label === "MemberOf");
    edges.forEach((e) => ids.add(e.end));
    return { nodes: g.nodes.filter((n) => ids.has(n.id)) as unknown as GraphPayload["nodes"], edges };
  }
}

export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  const id = request.nextUrl.searchParams.get("id");
  if (id === null || !isIdentityAnalysis(id)) {
    return NextResponse.json(EMPTY_GRAPH);
  }
  try {
    if (isMock()) return NextResponse.json(await mockAnalysis(id));
    return NextResponse.json(await runIdentityAnalysis(id));
  } catch (err) {
    return jsonError(err);
  }
}
