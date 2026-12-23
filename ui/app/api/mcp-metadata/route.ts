// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// OAuth 2.0 Protected Resource Metadata (RFC 9728) for the MCP endpoint, served
// at /.well-known/oauth-protected-resource[/api/mcp] (rewrites in next.config.ts).
// MCP clients read it to find the Keycloak realm to sign in with.
import { NextResponse } from "next/server";
import { authConfig } from "@/lib/auth/config";

export const dynamic = "force-dynamic";

export async function GET() {
  const cfg = authConfig();
  if (cfg.mode !== "oidc") return NextResponse.json({ error: "OAuth sign-in is not enabled" }, { status: 404 });
  return NextResponse.json(
    {
      resource: `${cfg.publicUrl.origin}/api/mcp`,
      authorization_servers: [cfg.issuer.href],
      bearer_methods_supported: ["header"],
      scopes_supported: ["openid"],
      resource_name: "Itopsy",
    },
    { headers: { "Cache-Control": "public, max-age=3600", "Access-Control-Allow-Origin": "*" } },
  );
}
