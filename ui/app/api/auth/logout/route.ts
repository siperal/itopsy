// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest } from "next/server";
import { authConfig } from "@/lib/auth/config";
import { currentCaller } from "@/lib/auth/guard";
import { endSession } from "@/lib/auth/oidc";
import { authPage } from "@/lib/auth/page";
import { SESSION_COOKIE } from "@/lib/auth/session";
import { messages } from "@/lib/i18n";
import { serverLang } from "@/lib/i18n/server";

export const dynamic = "force-dynamic";

/** Sign out of Itopsy and end the Keycloak session. POST only (see proxy.ts for the origin check). */
export async function POST(_request: NextRequest) {
  const cfg = authConfig();
  const caller = await currentCaller();
  if (caller?.mode === "oidc") {
    try {
      await endSession(caller.session);
      console.info(`auth: ${caller.session.username} signed out`);
    } catch (err) {
      // The cookie is removed anyway; the Keycloak session then ends at its idle timeout.
      console.error("auth: could not end the Keycloak session:", err);
    }
  }

  const lang = await serverLang();
  const { auth: t } = messages(lang);
  const res = authPage(lang, 200, t.signedOut, t.signedOutText, {
    label: t.signInAgain,
    href: "/api/auth/login",
  });
  const secure =
    cfg.mode === "oidc" && cfg.publicUrl.protocol === "https:"
      ? "; Secure"
      : "";
  res.headers.append(
    "set-cookie",
    `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secure}`,
  );
  res.headers.set("clear-site-data", '"cache"');
  return res;
}
