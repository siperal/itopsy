// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { authConfig } from "@/lib/auth/config";
import { cookieOptions } from "@/lib/auth/guard";
import { startLogin } from "@/lib/auth/oidc";
import { authPage } from "@/lib/auth/page";
import { messages } from "@/lib/i18n";
import { serverLang } from "@/lib/i18n/server";
import { LOGIN_COOKIE, now, safeReturnTo, seal } from "@/lib/auth/session";

export const dynamic = "force-dynamic";

const LOGIN_SECONDS = 10 * 60;

/** Start a sign-in: redirect to Keycloak. */
export async function GET(request: NextRequest) {
  const cfg = authConfig();
  if (cfg.mode === "off")
    return NextResponse.redirect(new URL("/", request.url));
  const lang = await serverLang();
  const { auth: t } = messages(lang);
  if (cfg.mode !== "oidc") {
    return authPage(
      lang,
      503,
      t.misconfigured,
      cfg.problems.map(t.problem).join("\n"),
    );
  }

  const returnTo = safeReturnTo(request.nextUrl.searchParams.get("returnTo"));
  try {
    const { url, tx } = await startLogin(returnTo, lang);
    const res = NextResponse.redirect(url);
    res.headers.set("cache-control", "no-store");
    res.cookies.set(
      LOGIN_COOKIE,
      await seal(tx, cfg.secret, "login", now() + LOGIN_SECONDS),
      { ...cookieOptions(cfg, LOGIN_SECONDS), path: "/api/auth" },
    );
    return res;
  } catch (err) {
    console.error("auth: cannot reach the identity provider:", err);
    return authPage(lang, 503, t.unavailable, t.cannotReach, {
      label: t.tryAgain,
      href: `/api/auth/login?returnTo=${encodeURIComponent(returnTo)}`,
    });
  }
}
