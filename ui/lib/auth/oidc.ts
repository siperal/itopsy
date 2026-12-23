// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * OpenID Connect against Keycloak (authorization code flow with PKCE, a
 * confidential client). Uses openid-client, which validates the ID token:
 * issuer, audience, signature, expiry and nonce.
 */

import * as client from "openid-client";
import { authConfig, rolesFrom, type AuthConfig } from "./config";
import type { Lang } from "../i18n/lang";
import { now, type LoginTransaction, type Session } from "./session";

type Oidc = Extract<AuthConfig, { mode: "oidc" }>;

/** Session length when Keycloak does not say (it normally does). */
const DEFAULT_SESSION_SECONDS = 10 * 60 * 60;
/** Re-validate with Keycloak at least this often, whatever the token lifetime. */
const MAX_REFRESH_SECONDS = 5 * 60;

let configuration: Promise<client.Configuration> | undefined;

export function oidcConfig(): Oidc {
  const cfg = authConfig();
  if (cfg.mode !== "oidc") throw new Error("OpenID Connect is not configured");
  return cfg;
}

/**
 * Discovery result, cached. The issuer URL is the one the browser uses; when
 * ITOPSY_AUTH_INTERNAL_URL is set, the UI server sends its own requests to that
 * origin instead (for example http://keycloak:8080 inside compose).
 */
export function oidcClient(): Promise<client.Configuration> {
  if (!configuration) {
    const cfg = oidcConfig();
    const customFetch: client.CustomFetch = (url, options) =>
      fetch(internalUrl(cfg, url), options as RequestInit);
    const insecure =
      cfg.issuer.protocol === "http:" ||
      cfg.internalOrigin?.startsWith("http:") === true;

    configuration = client
      .discovery(
        cfg.issuer,
        cfg.clientId,
        undefined,
        client.ClientSecretBasic(cfg.clientSecret),
        {
          [client.customFetch]: customFetch,
          execute: insecure ? [client.allowInsecureRequests] : [],
          timeout: 10,
        },
      )
      .then((c) => {
        c[client.customFetch] = customFetch;
        return c;
      })
      .catch((err) => {
        configuration = undefined; // retry on the next request, e.g. Keycloak still starting
        throw err;
      });
  }
  return configuration;
}

/** The URL the UI server uses for an identity-provider URL. */
function internalUrl(cfg: Oidc, url: string): string {
  return cfg.internalOrigin && url.startsWith(cfg.issuer.origin + "/")
    ? cfg.internalOrigin + url.slice(cfg.issuer.origin.length)
    : url;
}

export function callbackUrl(cfg: Oidc): string {
  return `${cfg.publicUrl.origin}/api/auth/callback`;
}

/** Where to send the browser to sign in, and the state to remember until it returns. */
export async function startLogin(
  returnTo: string,
  lang: Lang,
): Promise<{ url: URL; tx: LoginTransaction }> {
  const cfg = oidcConfig();
  const c = await oidcClient();
  const tx: LoginTransaction = {
    state: client.randomState(),
    nonce: client.randomNonce(),
    verifier: client.randomPKCECodeVerifier(),
    returnTo,
  };
  const url = client.buildAuthorizationUrl(c, {
    redirect_uri: callbackUrl(cfg),
    scope: "openid profile email",
    response_type: "code",
    state: tx.state,
    nonce: tx.nonce,
    code_challenge: await client.calculatePKCECodeChallenge(tx.verifier),
    code_challenge_method: "S256",
    // Shows the sign-in page in the language of the UI.
    ui_locales: lang,
  });
  return { url, tx };
}

/** Exchange the authorization code for tokens and build the session. */
export async function finishLogin(
  callback: URL,
  tx: LoginTransaction,
): Promise<Session> {
  const cfg = oidcConfig();
  const c = await oidcClient();
  // Validate against the public callback URL, not the URL the request reached
  // the server on (they differ behind a reverse proxy).
  const current = new URL(callbackUrl(cfg));
  current.search = callback.search;
  const tokens = await client.authorizationCodeGrant(c, current, {
    pkceCodeVerifier: tx.verifier,
    expectedState: tx.state,
    expectedNonce: tx.nonce,
    idTokenExpected: true,
  });
  return toSession(cfg, tokens);
}

/** Renew the session with the refresh token. Throws if Keycloak refuses it. */
export async function refreshSession(s: Session): Promise<Session> {
  const cfg = oidcConfig();
  const c = await oidcClient();
  const tokens = await client.refreshTokenGrant(c, s.rt);
  const next = toSession(cfg, tokens, s);
  if (next.sub !== s.sub) throw new Error("subject changed on refresh");
  return next;
}

/**
 * End the user's Keycloak session from the server, so signing out of Itopsy
 * also signs out of Keycloak without an extra confirmation page.
 */
export async function endSession(s: Session): Promise<void> {
  const cfg = oidcConfig();
  const c = await oidcClient();
  const endpoint = c.serverMetadata().end_session_endpoint;
  if (endpoint) {
    const res = await fetch(internalUrl(cfg, endpoint), {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization:
          "Basic " +
          Buffer.from(
            `${encodeURIComponent(cfg.clientId)}:${encodeURIComponent(cfg.clientSecret)}`,
          ).toString("base64"),
      },
      body: new URLSearchParams({ refresh_token: s.rt }).toString(),
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
    if (res.ok || res.status === 204) return;
  }
  await client.tokenRevocation(c, s.rt, { token_type_hint: "refresh_token" });
}

function toSession(
  cfg: Oidc,
  tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers,
  previous?: Session,
): Session {
  const claims = tokens.claims();
  if (!claims && !previous)
    throw new Error("no ID token in the token response");
  const rt = tokens.refresh_token ?? previous?.rt;
  if (!rt) throw new Error("no refresh token in the token response");

  const t = now();
  const accessLifetime = tokens.expiresIn() ?? MAX_REFRESH_SECONDS;
  const refreshLifetime = Number(
    (tokens as unknown as { refresh_expires_in?: number }).refresh_expires_in,
  );
  const sessionEnd =
    Number.isFinite(refreshLifetime) && refreshLifetime > 0
      ? t + refreshLifetime
      : (previous?.expiresAt ?? t + DEFAULT_SESSION_SECONDS);

  const c = (claims ?? {}) as Record<string, unknown>;
  const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);
  return {
    sub: str(c.sub) ?? previous!.sub,
    username:
      str(c.preferred_username) ?? previous?.username ?? str(c.sub) ?? "",
    name: str(c.name) ?? str(c.preferred_username) ?? previous?.name ?? "",
    email: str(c.email) ?? previous?.email,
    roles: claims ? rolesFrom(c[cfg.rolesClaim]) : (previous?.roles ?? []),
    sid: str(c.sid) ?? previous?.sid,
    rt,
    refreshAt: t + Math.max(30, Math.min(accessLifetime, MAX_REFRESH_SECONDS)),
    expiresAt: sessionEnd,
  };
}
