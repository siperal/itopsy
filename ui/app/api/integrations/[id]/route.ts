// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown, INTEGRATION_IDS } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

async function pass(id: string, init: RequestInit) {
  if (!INTEGRATION_IDS.has(id)) return NextResponse.json({ error: "unknown integration" }, { status: 404 });
  if (!hubConfigured()) return hubDown();
  try {
    return forward(await hubFetch(`/api/v1/integrations/${id}`, init));
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}

export async function PUT(request: NextRequest, ctx: Ctx) {
  const denied = await requireRole("admin");
  if (denied) return denied;
  const body = await request.text();
  if (body.length > 64_000) return NextResponse.json({ error: "request too large" }, { status: 413 });
  return pass((await ctx.params).id, { method: "PUT", headers: { "Content-Type": "application/json" }, body });
}

export async function DELETE(_: NextRequest, ctx: Ctx) {
  const denied = await requireRole("admin");
  if (denied) return denied;
  return pass((await ctx.params).id, { method: "DELETE" });
}
