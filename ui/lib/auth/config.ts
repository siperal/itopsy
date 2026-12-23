// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * Authentication settings, read from the environment on the server.
 *
 * Sign-in is on unless ITOPSY_AUTH=off. With sign-in on and a required setting
 * missing, every request is refused ("misconfigured"): the UI never falls back
 * to running without authentication by accident.
 */

export type Role = "viewer" | "admin";

/** A missing or wrong setting; worded by `auth.problem` in lib/i18n. */
export type AuthProblem =
  | { code: "mode"; value: string }
  | { code: "missing" | "url" | "short"; name: string };

export type AuthConfig =
  | { mode: "off" }
  | { mode: "misconfigured"; problems: AuthProblem[] }
  | {
      mode: "oidc";
      /** Issuer as the browser sees it, e.g. https://auth.example.com/realms/itopsy */
      issuer: URL;
      /** Origin the UI server uses to reach the issuer, if different (e.g. http://keycloak:8080). */
      internalOrigin?: string;
      clientId: string;
      clientSecret: string;
      /** Secret the session cookie is encrypted with. */
      secret: string;
      /** Public origin of the UI, e.g. https://itopsy.example.com */
      publicUrl: URL;
      /** Name of the claim that carries the Itopsy roles. */
      rolesClaim: string;
    };

let cached: AuthConfig | undefined;

export function authConfig(): AuthConfig {
  if (!cached) cached = load(process.env);
  return cached;
}

export function load(env: NodeJS.ProcessEnv): AuthConfig {
  const mode = (env.ITOPSY_AUTH ?? "keycloak").trim().toLowerCase();
  if (mode === "off" || mode === "none" || mode === "false") {
    return { mode: "off" };
  }

  const problems: AuthProblem[] = [];
  if (mode !== "keycloak" && mode !== "oidc") {
    problems.push({ code: "mode", value: mode });
  }
  const issuer = parseUrl(
    env.ITOPSY_AUTH_ISSUER,
    "ITOPSY_AUTH_ISSUER",
    problems,
  );
  const publicUrl = parseUrl(
    env.ITOPSY_PUBLIC_URL,
    "ITOPSY_PUBLIC_URL",
    problems,
  );
  const internal = env.ITOPSY_AUTH_INTERNAL_URL?.trim()
    ? parseUrl(
        env.ITOPSY_AUTH_INTERNAL_URL,
        "ITOPSY_AUTH_INTERNAL_URL",
        problems,
      )
    : undefined;
  const clientId = env.ITOPSY_AUTH_CLIENT_ID?.trim() || "itopsy-ui";
  const clientSecret = env.ITOPSY_AUTH_CLIENT_SECRET?.trim() ?? "";
  const secret = env.ITOPSY_AUTH_SECRET?.trim() ?? "";

  if (!clientSecret || clientSecret.startsWith("CHANGE_ME")) {
    problems.push({ code: "missing", name: "ITOPSY_AUTH_CLIENT_SECRET" });
  }
  if (secret.length < 32 || secret.startsWith("CHANGE_ME")) {
    problems.push({ code: "short", name: "ITOPSY_AUTH_SECRET" });
  }

  if (problems.length || !issuer || !publicUrl) {
    return { mode: "misconfigured", problems };
  }
  return {
    mode: "oidc",
    issuer: new URL(issuer.href.replace(/\/+$/, "")),
    internalOrigin: internal?.origin,
    clientId,
    clientSecret,
    secret,
    publicUrl: new URL(publicUrl.origin), // the UI is served at the root of its origin
    rolesClaim: env.ITOPSY_AUTH_ROLES_CLAIM?.trim() || "roles",
  };
}

function parseUrl(
  value: string | undefined,
  name: string,
  problems: AuthProblem[],
): URL | undefined {
  if (!value?.trim()) {
    problems.push({ code: "missing", name });
    return undefined;
  }
  try {
    const u = new URL(value.trim());
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error();
    return u;
  } catch {
    problems.push({ code: "url", name });
    return undefined;
  }
}

/** Roles a user holds, from the roles claim. "admin" implies "viewer". */
export function rolesFrom(claim: unknown): Role[] {
  const list = Array.isArray(claim) ? claim.map(String) : [];
  const roles = new Set<Role>();
  if (list.includes("admin")) roles.add("admin").add("viewer");
  if (list.includes("viewer")) roles.add("viewer");
  return [...roles];
}
