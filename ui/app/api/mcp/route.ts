// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// MCP endpoint (Streamable HTTP, stateless, JSON responses). See docs/mcp.md.
// Not covered by proxy.ts: it authenticates bearer tokens itself.
import { NextRequest, NextResponse } from "next/server";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { authConfig } from "@/lib/auth/config";
import { authenticateBearer, resourceMetadataUrl } from "@/lib/auth/bearer";
import { buildServer } from "@/lib/mcp/server";

export const dynamic = "force-dynamic";

const MAX_BODY = 1 << 20;

function jsonRpcError(status: number, message: string, headers: Record<string, string> = {}) {
  return NextResponse.json({ jsonrpc: "2.0", error: { code: -32000, message }, id: null }, { status, headers });
}

/** Browsers send Origin; a foreign one means a web page is trying to reach the endpoint (DNS rebinding). */
function foreignOrigin(request: NextRequest): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  const cfg = authConfig();
  if (cfg.mode === "oidc") return origin !== cfg.publicUrl.origin;
  try {
    return new URL(origin).host !== (request.headers.get("x-forwarded-host") ?? request.headers.get("host"));
  } catch {
    return true;
  }
}

export async function POST(request: NextRequest) {
  if (foreignOrigin(request)) return jsonRpcError(403, "cross-origin requests are not allowed");
  if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY) return jsonRpcError(413, "request too large");

  const auth = await authenticateBearer(request.headers);
  if (!auth.ok) {
    const cfg = authConfig();
    const headers: Record<string, string> = {};
    if (auth.status === 401 && cfg.mode === "oidc") {
      const hadToken = request.headers.has("authorization");
      headers["WWW-Authenticate"] =
        `Bearer resource_metadata="${resourceMetadataUrl(cfg)}"` + (hadToken ? `, error="invalid_token"` : "");
    }
    return jsonRpcError(auth.status, auth.error, headers);
  }

  const server = buildServer(auth.caller);
  const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  try {
    await server.connect(transport);
    return await transport.handleRequest(request);
  } finally {
    // JSON responses are complete when handleRequest returns.
    void server.close();
  }
}

// Stateless server: no server-initiated stream and no sessions to end.
function notAllowed() {
  return jsonRpcError(405, "method not allowed; use POST", { Allow: "POST" });
}
export const GET = notAllowed;
export const DELETE = notAllowed;
