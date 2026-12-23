// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { authConfig } from "@/lib/auth/config";
import { cookieOptions } from "@/lib/auth/guard";
import { finishLogin } from "@/lib/auth/oidc";
import { authPage } from "@/lib/auth/page";
import { messages } from "@/lib/i18n";
import { serverLang } from "@/lib/i18n/server";
import {
  LOGIN_COOKIE,
  SESSION_COOKIE,
  now,
  seal,
  unseal,
  type LoginTransaction,
} from "@/lib/auth/session";

export const dynamic = "force-dynamic";

/** Keycloak redirects back here with an authorization code. */
export async function GET(request: NextRequest) {
  const cfg = authConfig();
  if (cfg.mode !== "oidc")
    return NextResponse.redirect(new URL("/", request.url));

  const lang = await serverLang();
  const { auth: t } = messages(lang);
  const retry = { label: t.signInAgain, href: "/api/auth/login" };

  const tx = await unseal<LoginTransaction>(
    request.cookies.get(LOGIN_COOKIE)?.value,
    cfg.secret,
    "login",
  );
  const params = request.nextUrl.searchParams;
  // Without the state of a sign-in from this browser, the parameters may come
  // from a crafted link: never show their text.
  if (!tx || params.get("state") !== tx.state) {
    return clearLogin(authPage(lang, 400, t.expired, t.expiredText, retry));
  }
  if (params.get("error")) {
    // e.g. the user cancelled, or Keycloak refused the client
    return clearLogin(
      authPage(
        lang,
        400,
        t.incomplete,
        params.get("error_description") || params.get("error")!,
        retry,
      ),
    );
  }

  try {
    const session = await finishLogin(request.nextUrl, tx);
    const target = new URL(tx.returnTo, cfg.publicUrl.origin);
    const res = NextResponse.redirect(target, 303);
    res.headers.set("cache-control", "no-store");
    res.cookies.set(
      SESSION_COOKIE,
      await seal(session, cfg.secret, "session", session.expiresAt),
      cookieOptions(cfg, session.expiresAt - now()),
    );
    console.info(
      `auth: ${session.username} signed in (roles: ${session.roles.join(",") || "none"})`,
    );
    return clearLogin(res);
  } catch (err) {
    console.error("auth: sign-in failed:", err);
    return clearLogin(authPage(lang, 400, t.failed, t.failedText, retry));
  }
}

function clearLogin<T extends Response>(res: T): T {
  res.headers.append(
    "set-cookie",
    `${LOGIN_COOKIE}=; Path=/api/auth; Max-Age=0; HttpOnly; SameSite=Lax`,
  );
  return res;
}
