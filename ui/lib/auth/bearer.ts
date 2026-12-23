// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * Bearer authentication for headless clients (the MCP endpoint). Two kinds of
 * token are accepted:
 *
 *  - Itopsy API tokens ("itp_..."), issued by an admin and checked by the hub;
 *  - Keycloak access tokens for the `itopsy-mcp` client (the MCP OAuth flow),
 *    checked against the realm's signing keys, audience and roles.
 *
 * Browser sessions are not accepted here: the endpoint has no CSRF protection
 * because it never relies on cookies.
 */

import { createHash } from "crypto";
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import { authConfig, rolesFrom, type AuthConfig } from "./config";
import { hubConfigured, hubFetch } from "../hub";
import type { McpCaller } from "../mcp/server";

type Oidc = Extract<AuthConfig, { mode: "oidc" }>;

/** Audience Keycloak puts in tokens for the MCP client (an audience mapper). */
export const MCP_AUDIENCE = process.env.ITOPSY_MCP_AUDIENCE?.trim() || "itopsy-mcp";

export type BearerResult =
  | { ok: true; caller: McpCaller }
  | { ok: false; status: 401 | 403 | 503; error: string };

export async function authenticateBearer(headers: Headers): Promise<BearerResult> {
  const cfg = authConfig();
  if (cfg.mode === "misconfigured") return { ok: false, status: 503, error: "sign-in is not configured" };

  const header = headers.get("authorization") ?? "";
  const token = /^Bearer\s+(.+)$/i.exec(header)?.[1]?.trim();
  if (!token) {
    // Sign-in off (demo): read-only access without a token; run_cypher still needs an admin API token.
    if (cfg.mode === "off") return { ok: true, caller: { via: "off", name: "anonymous", role: "viewer" } };
    return { ok: false, status: 401, error: "missing bearer token" };
  }
  if (token.startsWith("itp_")) return verifyApiToken(token);
  if (cfg.mode !== "oidc") return { ok: false, status: 401, error: "only Itopsy API tokens are accepted while sign-in is off" };
  return verifyAccessToken(cfg, token);
}

// ---------------------------------------------------------------------------
// API tokens: verified by the hub, cached briefly so a burst of tool calls
// costs one hub request. A revoked token stops working within CACHE_MS.

const CACHE_MS = 60_000;
const cache = new Map<string, { until: number; result: BearerResult }>();

async function verifyApiToken(token: string): Promise<BearerResult> {
  const key = createHash("sha256").update(token).digest("hex");
  const hit = cache.get(key);
  if (hit && hit.until > Date.now()) return hit.result;
  if (!hubConfigured()) return { ok: false, status: 503, error: "API tokens need the hub (ITOPSY_ADMIN_TOKEN is not set)" };

  let result: BearerResult;
  try {
    const res = await hubFetch("/api/v1/tokens/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
      signal: AbortSignal.timeout(10_000),
    });
    if (res.status === 401) result = { ok: false, status: 401, error: "invalid, expired or revoked API token" };
    else if (!res.ok) return { ok: false, status: 503, error: `the hub answered ${res.status}` }; // not cached
    else {
      const t = (await res.json()) as { name: string; role: string };
      result = { ok: true, caller: { via: "token", name: `token:${t.name}`, role: t.role === "admin" ? "admin" : "viewer" } };
    }
  } catch {
    return { ok: false, status: 503, error: "the hub is unreachable" };
  }
  if (cache.size > 1000) cache.clear();
  cache.set(key, { until: Date.now() + CACHE_MS, result });
  return result;
}

// ---------------------------------------------------------------------------
// Keycloak access tokens

let jwks: { issuer: string; get: JWTVerifyGetKey } | undefined;

function keySet(cfg: Oidc): JWTVerifyGetKey {
  if (!jwks || jwks.issuer !== cfg.issuer.href) {
    // The UI server may reach Keycloak at another origin (inside compose).
    const certs = `${cfg.issuer.href}/protocol/openid-connect/certs`;
    const url =
      cfg.internalOrigin && certs.startsWith(cfg.issuer.origin + "/")
        ? cfg.internalOrigin + certs.slice(cfg.issuer.origin.length)
        : certs;
    jwks = { issuer: cfg.issuer.href, get: createRemoteJWKSet(new URL(url), { cooldownDuration: 30_000 }) };
  }
  return jwks.get;
}

async function verifyAccessToken(cfg: Oidc, token: string): Promise<BearerResult> {
  try {
    const { payload } = await jwtVerify(token, keySet(cfg), {
      issuer: cfg.issuer.href,
      audience: MCP_AUDIENCE,
      algorithms: ["RS256", "PS256", "ES256"],
      clockTolerance: 30,
    });
    const roles = rolesFrom(payload[cfg.rolesClaim]);
    if (!roles.includes("viewer")) return { ok: false, status: 403, error: "the user holds neither the viewer nor the admin role" };
    const name = String(payload.preferred_username ?? payload.sub ?? "unknown");
    return { ok: true, caller: { via: "oauth", name, role: roles.includes("admin") ? "admin" : "viewer" } };
  } catch (err) {
    const code = (err as { code?: string }).code ?? "";
    if (code === "ERR_JWKS_TIMEOUT" || code === "ERR_JOSE_GENERIC" || /fetch|ECONNREFUSED/i.test(String(err))) {
      console.error("mcp auth: cannot reach Keycloak signing keys:", err);
      return { ok: false, status: 503, error: "cannot verify the token now: identity provider unreachable" };
    }
    return { ok: false, status: 401, error: "invalid or expired access token" };
  }
}

/** URL of the protected-resource metadata (RFC 9728) for the MCP endpoint. */
export function resourceMetadataUrl(cfg: Oidc): string {
  return `${cfg.publicUrl.origin}/.well-known/oauth-protected-resource/api/mcp`;
}
