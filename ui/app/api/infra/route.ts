// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { readGraph } from "@/lib/db";
import { graphResponse } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

// AD computers that correlate.Run linked to a host or device are included,
// so the infrastructure view shows which machines are domain members.
const LABELS =
  "Device|Host|IPAddress|MACAddress|OperatingSystem|Service|Software|Subnet";

export async function GET() {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  return graphResponse("infra", () =>
    readGraph(
      `MATCH (n:${LABELS})
       OPTIONAL MATCH (n)-[r]-(m:${LABELS})
       RETURN n, r, m
       UNION
       MATCH (n:Computer)-[r:SAME_AS]->(m)
       WHERE m:Device OR m:Host
       RETURN n, r, m`,
    ),
  );
}
