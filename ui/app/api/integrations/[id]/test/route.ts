// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown, INTEGRATION_IDS } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

export async function POST(_: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const denied = await requireRole("admin");
  if (denied) return denied;
  const { id } = await ctx.params;
  if (!INTEGRATION_IDS.has(id)) return NextResponse.json({ error: "unknown integration" }, { status: 404 });
  if (!hubConfigured()) return hubDown();
  try {
    return forward(await hubFetch(`/api/v1/integrations/${id}/test`, { method: "POST" }));
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
