// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * Runs before every page and API request (see `config.matcher`):
 *
 *  1. refuses cross-site state-changing requests (CSRF), even with sign-in off;
 *  2. sends visitors without a session to Keycloak, or answers 401 for the API;
 *  3. re-validates the session with Keycloak when it is due, so disabled users
 *     and ended sessions lose access within minutes;
 *  4. refuses users who hold neither the viewer nor the admin role.
 *
 * Route handlers check the session again (lib/auth/guard.ts).
 */

import { NextRequest, NextResponse } from "next/server";
import { ResponseBodyError } from "openid-client";
import { authConfig, type AuthConfig } from "@/lib/auth/config";
import { cookieOptions } from "@/lib/auth/guard";
import { refreshSession } from "@/lib/auth/oidc";
import { authPage } from "@/lib/auth/page";
import { SAFE_METHODS, sameOrigin } from "@/lib/auth/origin";
import {
  now,
  seal,
  SESSION_COOKIE,
  unseal,
  type Session,
} from "@/lib/auth/session";
import { messages } from "@/lib/i18n";
import { LANG_COOKIE, pickLang, type Lang } from "@/lib/i18n/lang";

type Oidc = Extract<AuthConfig, { mode: "oidc" }>;

let warned = false;

/** Parallel requests share one refresh per refresh token. */
const refreshing = new Map<string, Promise<Session>>();

export async function proxy(request: NextRequest) {
  const cfg = authConfig();
  const { pathname, search } = request.nextUrl;
  const isApi = pathname.startsWith("/api/");
  const lang = requestLang(request);
  const { auth: t } = messages(lang);

  if (!SAFE_METHODS.has(request.method) && !sameOrigin(request.headers, cfg)) {
    return deny(lang, isApi, 403, t.crossSite, t.crossSiteText);
  }

  if (cfg.mode === "off") return NextResponse.next();
  if (cfg.mode === "misconfigured") {
    if (!warned)
      console.error(
        "auth: sign-in is not configured:",
        cfg.problems.map(messages("en").auth.problem).join("; "),
      );
    warned = true;
    return deny(
      lang,
      isApi,
      503,
      t.misconfigured,
      cfg.problems.map(t.problem).join("\n"),
    );
  }

  // Sign-in itself, and /api/auth/me, which answers 401 on its own.
  if (pathname.startsWith("/api/auth/")) return NextResponse.next();

  let session = await unseal<Session>(
    request.cookies.get(SESSION_COOKIE)?.value,
    cfg.secret,
    "session",
  );
  if (!session || session.expiresAt <= now()) {
    return signIn(request, cfg, isApi, pathname + search);
  }

  let renewed: string | undefined;
  if (session.refreshAt <= now()) {
    try {
      session = await refresh(session);
      renewed = await seal(session, cfg.secret, "session", session.expiresAt);
    } catch (err) {
      if (err instanceof ResponseBodyError) {
        // Keycloak refused the refresh token: session ended, user disabled, or
        // the session reached its maximum lifetime.
        return signIn(request, cfg, isApi, pathname + search);
      }
      console.error("auth: cannot re-validate the session:", err);
      return deny(lang, isApi, 503, t.unavailable, t.cannotRevalidate);
    }
  }

  if (!session.roles.includes("viewer")) {
    return deny(
      lang,
      isApi,
      403,
      t.noAccess,
      t.noAccessText(session.username),
      { label: t.signOut, post: "/api/auth/logout" },
    );
  }

  if (!renewed) return NextResponse.next();

  // Hand the renewed cookie to the route handler and to the browser.
  request.cookies.set(SESSION_COOKIE, renewed);
  const headers = new Headers(request.headers);
  headers.set("cookie", request.cookies.toString());
  const res = NextResponse.next({ request: { headers } });
  res.cookies.set(
    SESSION_COOKIE,
    renewed,
    cookieOptions(cfg, session.expiresAt - now()),
  );
  return res;
}

function refresh(s: Session): Promise<Session> {
  let p = refreshing.get(s.rt);
  if (!p) {
    p = refreshSession(s).finally(() =>
      setTimeout(() => refreshing.delete(s.rt), 5_000),
    );
    refreshing.set(s.rt, p);
  }
  return p;
}

function signIn(
  request: NextRequest,
  cfg: Oidc,
  isApi: boolean,
  returnTo: string,
) {
  const res =
    isApi || request.method !== "GET"
      ? NextResponse.json(
          { error: messages(requestLang(request)).api.signInRequired },
          { status: 401 },
        )
      : NextResponse.redirect(
          new URL(
            `/api/auth/login?returnTo=${encodeURIComponent(returnTo)}`,
            cfg.publicUrl.origin,
          ),
        );
  if (request.cookies.has(SESSION_COOKIE)) {
    res.cookies.set(SESSION_COOKIE, "", cookieOptions(cfg, 0));
  }
  return res;
}

function requestLang(request: NextRequest): Lang {
  return pickLang(
    request.cookies.get(LANG_COOKIE)?.value,
    request.headers.get("accept-language"),
  );
}

function deny(
  lang: Lang,
  isApi: boolean,
  status: number,
  title: string,
  message: string,
  action?: Parameters<typeof authPage>[4],
) {
  return isApi
    ? NextResponse.json(
        { error: `${title}. ${message.replace(/\n/g, " ")}` },
        { status },
      )
    : authPage(lang, status, title, message, action);
}

export const config = {
  // Upload routes are left out: Next.js buffers request bodies for the proxy and
  // cuts them at 10 MB. Their handler runs the same checks itself
  // (requireRole with `request`, in app/api/hub/[...path]/route.ts).
  // The MCP endpoint and its OAuth metadata are left out too: MCP clients send
  // bearer tokens, not session cookies (app/api/mcp/route.ts, lib/auth/bearer.ts).
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|robots\\.txt|fonts/|api/hub/import$|api/hub/tools/[^/]+/upload$|api/mcp$|api/mcp-metadata$|\\.well-known/oauth-protected-resource).*)",
  ],
};
