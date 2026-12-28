// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
// Jira, ServiceNow and webhook settings (admin). The hub stores them; secrets
// are write-only (collector/internal/hub/integrations.go).
import { NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { forward, hubDown } from "@/lib/hubForward";

export const dynamic = "force-dynamic";

export async function GET() {
  const denied = await requireRole("admin");
  if (denied) return denied;
  if (!hubConfigured()) return hubDown();
  try {
    return forward(await hubFetch("/api/v1/integrations"));
  } catch {
    return NextResponse.json({ error: "hub unreachable", code: "hub_unreachable" }, { status: 503 });
  }
}
