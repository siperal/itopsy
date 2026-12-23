// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// What changed between two findings snapshots (kept by the hub).
import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { hubDown } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

const SNAPSHOT = /^(latest|previous|\d{8}T\d{6}\.\d{3}-[0-9a-f]{6})$/;

export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  const q = new URLSearchParams();
  for (const k of ["from", "to"]) {
    const v = request.nextUrl.searchParams.get(k);
    if (!v) continue;
    if (!SNAPSHOT.test(v)) return NextResponse.json({ error: `invalid ${k}` }, { status: 400 });
    q.set(k, v);
  }
  try {
    const [snaps, diff] = await Promise.all([hubFetch("/api/v1/findings/snapshots"), hubFetch(`/api/v1/findings/diff?${q}`)]);
    if (!snaps.ok || !diff.ok) return NextResponse.json({ error: `hub answered ${snaps.ok ? diff.status : snaps.status}` }, { status: 502 });
    return NextResponse.json({ ...(await snaps.json()), diff: await diff.json() }, { headers: { "Cache-Control": "no-store" } });
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
