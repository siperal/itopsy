// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * Authorisation checks for route handlers. The proxy (proxy.ts) already turns
 * away requests without a valid session; route handlers check again, so a
 * matcher change can never expose a route by accident.
 */

import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { authConfig, type AuthConfig, type Role } from "./config";
import { serverMessages } from "../i18n/server";
import { refreshSession } from "./oidc";
import { SAFE_METHODS, sameOrigin } from "./origin";
import { now, SESSION_COOKIE, unseal, type Session } from "./session";

export type Caller = { mode: "off" } | { mode: "oidc"; session: Session };

/** The signed-in user, or null. Sign-in off yields { mode: "off" }. */
export async function currentCaller(): Promise<Caller | null> {
  const cfg = authConfig();
  if (cfg.mode === "off") return { mode: "off" };
  if (cfg.mode !== "oidc") return null;
  const jar = await cookies();
  const session = await unseal<Session>(
    jar.get(SESSION_COOKIE)?.value,
    cfg.secret,
    "session",
  );
  if (!session || session.expiresAt <= now()) return null;
  return { mode: "oidc", session };
}

export function hasRole(caller: Caller, role: Role): boolean {
  return caller.mode === "off" || caller.session.roles.includes(role);
}

/**
 * Returns a 401/403 response when the caller may not proceed, otherwise null:
 *
 *   const denied = await requireRole("admin");
 *   if (denied) return denied;
 *
 * Pass the request for routes the proxy does not cover: the guard then also
 * checks the origin and re-validates a due session with Keycloak.
 */
export async function requireRole(
  role: Role,
  outsideProxy?: Request,
): Promise<NextResponse | null> {
  if (outsideProxy) {
    // Routes the proxy does not cover (uploads) repeat its checks here.
    const cfg = authConfig();
    if (
      !SAFE_METHODS.has(outsideProxy.method) &&
      !sameOrigin(outsideProxy.headers, cfg)
    ) {
      return NextResponse.json(
        { error: (await serverMessages()).api.crossSite },
        { status: 403 },
      );
    }
    if (cfg.mode === "misconfigured") {
      return NextResponse.json(
        { error: (await serverMessages()).auth.misconfigured },
        { status: 503 },
      );
    }
  }
  let caller = await currentCaller();
  if (
    outsideProxy &&
    caller?.mode === "oidc" &&
    caller.session.refreshAt <= now()
  ) {
    try {
      caller = { mode: "oidc", session: await refreshSession(caller.session) };
    } catch {
      caller = null; // refused or unreachable: fail closed
    }
  }
  if (!caller) {
    return NextResponse.json(
      { error: (await serverMessages()).api.signInRequired },
      { status: 401 },
    );
  }
  if (!hasRole(caller, role)) {
    const { api } = await serverMessages();
    return NextResponse.json(
      { error: role === "admin" ? api.adminNeeded : api.denied },
      { status: 403 },
    );
  }
  return null;
}

export function cookieOptions(
  cfg: Extract<AuthConfig, { mode: "oidc" }>,
  maxAge: number,
) {
  return {
    httpOnly: true,
    secure: cfg.publicUrl.protocol === "https:",
    sameSite: "lax" as const,
    path: "/",
    maxAge: Math.max(0, maxAge),
  };
}
