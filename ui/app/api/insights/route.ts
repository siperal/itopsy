// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { loadDataset } from "@/lib/dataset";
import { serverLang } from "@/lib/i18n/server";
import { buildInsights } from "@/lib/insights";
import { jsonError } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  try {
    const d = await loadDataset(request.nextUrl.searchParams.has("refresh"));
    return NextResponse.json(buildInsights(d, await serverLang()));
  } catch (err) {
    return jsonError(err);
  }
}
