// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { readGraph } from "@/lib/db";
import { graphResponse } from "@/lib/route";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

// Hosts and devices linked to a computer (SAME_AS) are included, so an
// attack path can be followed to the machine's services and software.
const LABELS =
  "User|Computer|Group|Domain|OU|GPO|Container|EnterpriseCA|RootCA|NTAuthStore|AIACA|CertTemplate";

export async function GET() {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  return graphResponse("identity", () =>
    readGraph(
      `MATCH (n:${LABELS})
       OPTIONAL MATCH (n)-[r]->(m:${LABELS})
       RETURN n, r, m
       UNION
       MATCH (n:Computer)-[r:SAME_AS]->(m)
       RETURN n, r, m`,
    ),
  );
}
