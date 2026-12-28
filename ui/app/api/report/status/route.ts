// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

/** Whether SMTP is set up, when the last report went out, and when the next is due. */
export async function GET() {
  const denied = await requireRole("admin");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  try {
    return forward(await hubFetch("/api/v1/report/status"));
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
