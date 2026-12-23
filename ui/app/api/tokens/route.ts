// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// API tokens for headless clients (MCP): admins list and issue them here; the
// hub stores them hashed (collector/internal/hub/tokens.go).
import { NextRequest, NextResponse } from "next/server";
import { currentCaller, requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

export async function GET() {
  const denied = await requireRole("admin");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  try {
    return forward(await hubFetch("/api/v1/tokens"));
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}

export async function POST(request: NextRequest) {
  const denied = await requireRole("admin");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  let body: { name?: unknown; role?: unknown; expiresInDays?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }
  const days = Number(body.expiresInDays ?? 0);
  if (!Number.isInteger(days) || days < 0 || days > 3650) {
    return NextResponse.json({ error: "expiresInDays must be 0 (never) to 3650" }, { status: 400 });
  }
  const caller = await currentCaller();
  const createdBy = caller?.mode === "oidc" ? caller.session.username : "sign-in off";
  try {
    const res = await hubFetch("/api/v1/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: String(body.name ?? ""),
        role: String(body.role ?? ""),
        expires: days ? new Date(Date.now() + days * 86_400_000).toISOString() : undefined,
        createdBy,
      }),
    });
    return forward(res);
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
