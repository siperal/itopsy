// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

export async function DELETE(_: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const denied = await requireRole("admin");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  const { id } = await ctx.params;
  if (!/^[0-9a-f]{16}$/.test(id)) return NextResponse.json({ error: "invalid token id" }, { status: 400 });
  try {
    return forward(await hubFetch(`/api/v1/tokens/${id}`, { method: "DELETE" }));
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
