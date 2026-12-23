// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { AuthConfig } from "./config";

export const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * True if a request came from an Itopsy page (CSRF check for POST and DELETE).
 * Browsers send Origin on every such request; requests without it (scripts)
 * carry no session cookie, so they are left to the session check.
 */
export function sameOrigin(headers: Headers, cfg: AuthConfig): boolean {
  const origin = headers.get("origin");
  if (!origin) {
    const site = headers.get("sec-fetch-site");
    return !site || site === "same-origin" || site === "none";
  }
  if (cfg.mode === "oidc") return origin === cfg.publicUrl.origin;
  try {
    const host = headers.get("x-forwarded-host") ?? headers.get("host");
    return new URL(origin).host === host;
  } catch {
    return false;
  }
}
