// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Tickets of findings in Jira and ServiceNow. Viewers see them; admins create them.
import { NextRequest, NextResponse } from "next/server";
import { currentCaller, requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown, TRACKERS } from "@/lib/hubForward";
import { pushSnapshot } from "@/lib/snapshots";

export const dynamic = "force-dynamic";

/** Tickets, and which trackers are enabled (for the Create ticket buttons). */
export async function GET() {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  try {
    const [tickets, integ] = await Promise.all([hubFetch("/api/v1/tickets"), hubFetch("/api/v1/integrations")]);
    if (!tickets.ok) return forward(tickets);
    const { integrations = [] } = integ.ok ? ((await integ.json()) as { integrations?: { id: string; enabled: boolean }[] }) : {};
    return NextResponse.json(
      {
        ...(await tickets.json()),
        trackers: integrations.filter((i) => i.enabled && TRACKERS.has(i.id)).map((i) => i.id),
      },
      { headers: { "Cache-Control": "no-store" } },
    );
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}

export async function POST(request: NextRequest) {
  const denied = await requireRole("admin");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  let body: { findingId?: unknown; provider?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "invalid JSON" }, { status: 400 });
  }
  const findingId = String(body.findingId ?? "");
  const provider = String(body.provider ?? "");
  if (!findingId || findingId.length > 512 || !TRACKERS.has(provider)) {
    return NextResponse.json({ error: "findingId and a provider (jira, servicenow) are required" }, { status: 400 });
  }
  const caller = await currentCaller();
  const createdBy = caller?.mode === "oidc" ? caller.session.username : "admin";
  try {
    // The hub creates the ticket from its latest snapshot: send the current findings first.
    await pushSnapshot();
    return forward(
      await hubFetch("/api/v1/tickets", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ findingId, provider, createdBy }),
      }),
    );
  } catch (err) {
    return NextResponse.json({ error: err instanceof Error ? err.message : "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
