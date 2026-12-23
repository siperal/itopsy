// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { readGraph } from "@/lib/db";
import { graphResponse } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

export async function GET() {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  return graphResponse("device", () =>
    readGraph(`MATCH (n:Device) RETURN n ORDER BY n.id`),
  );
}
