// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { loadDataset, warningText } from "@/lib/dataset";
import { computeFindings } from "@/lib/findings";
import { serverLang } from "@/lib/i18n/server";
import { jsonError } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  try {
    const d = await loadDataset(request.nextUrl.searchParams.has("refresh"));
    const lang = await serverLang();
    return NextResponse.json({
      source: d.source,
      generatedAt: d.generatedAt,
      findings: computeFindings(d, lang),
      warnings: d.warnings.map((w) => warningText(w, lang)),
    });
  } catch (err) {
    return jsonError(err);
  }
}
