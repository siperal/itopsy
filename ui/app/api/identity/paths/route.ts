// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Attack paths from one principal to up to three targets: ?source=&target=&target=
import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { findPaths, pathParams, PathInputError } from "@/lib/paths";
import { jsonError } from "@/lib/route";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  const q = request.nextUrl.searchParams;
  try {
    return NextResponse.json(await findPaths(pathParams(q.get("source"), q.getAll("target"))));
  } catch (err) {
    if (err instanceof PathInputError) return NextResponse.json({ error: err.message }, { status: 400 });
    return jsonError(err);
  }
}
