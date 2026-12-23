// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

const CONNECTORS = new Set(["entra", "azure", "aws", "gcp"]);

/** Starts a connector run on the hub now. */
export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const denied = await requireRole("admin");
  if (denied) return denied;
  const { id } = await params;
  if (!CONNECTORS.has(id)) return NextResponse.json({ error: "unknown connector" }, { status: 404 });
  if (!hubConfigured()) return hubDown();
  try {
    return forward(await hubFetch(`/api/v1/connectors/${id}/run`, { method: "POST" }));
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
