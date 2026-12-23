// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * Sessions live in an encrypted, HttpOnly cookie (JWE, A256GCM), so the UI
 * keeps no server-side state. The cookie carries the user's identity, roles and
 * Keycloak refresh token. The proxy refreshes it whenever the access token
 * lifetime has passed, so a user disabled or signed out in Keycloak loses
 * access within one access-token lifetime (5 minutes by default).
 */

import { EncryptJWT, jwtDecrypt } from "jose";
import type { Role } from "./config";

export const SESSION_COOKIE = "itopsy_session";
export const LOGIN_COOKIE = "itopsy_login";

export type Session = {
  sub: string;
  username: string;
  name: string;
  email?: string;
  roles: Role[];
  /** Keycloak session id, for logging. */
  sid?: string;
  /** Refresh token. */
  rt: string;
  /** When the identity must be re-validated with Keycloak (epoch seconds). */
  refreshAt: number;
  /** When the session ends at the latest (epoch seconds). */
  expiresAt: number;
};

/** State of a sign-in in progress, between the redirect to Keycloak and the callback. */
export type LoginTransaction = {
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
};

const keys = new Map<string, Promise<Uint8Array>>();

function keyFor(secret: string, purpose: string): Promise<Uint8Array> {
  const id = purpose + "\0" + secret;
  let k = keys.get(id);
  if (!k) {
    k = crypto.subtle
      .digest(
        "SHA-256",
        new TextEncoder().encode(`itopsy:${purpose}:${secret}`),
      )
      .then((d) => new Uint8Array(d));
    keys.set(id, k);
  }
  return k;
}

export async function seal(
  value: object,
  secret: string,
  purpose: "session" | "login",
  expiresAt: number,
): Promise<string> {
  return new EncryptJWT({ v: value })
    .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
    .setIssuedAt()
    .setExpirationTime(expiresAt)
    .encrypt(await keyFor(secret, purpose));
}

export async function unseal<T>(
  token: string | undefined,
  secret: string,
  purpose: "session" | "login",
): Promise<T | null> {
  if (!token) return null;
  try {
    const { payload } = await jwtDecrypt(token, await keyFor(secret, purpose), {
      keyManagementAlgorithms: ["dir"],
      contentEncryptionAlgorithms: ["A256GCM"],
    });
    return (payload.v as T) ?? null;
  } catch {
    return null; // expired, tampered with, or encrypted with another secret
  }
}

export function now(): number {
  return Math.floor(Date.now() / 1000);
}

/** A relative path on this site, or "/" — never an open redirect. */
export function safeReturnTo(value: string | null | undefined): string {
  if (
    !value ||
    !value.startsWith("/") ||
    /[\s\\\u0000-\u001f\u007f]/.test(value)
  )
    return "/";
  // Resolve it the way the browser will: it must stay on this origin.
  const base = "http://itopsy.invalid";
  let u: URL;
  try {
    u = new URL(value, base);
  } catch {
    return "/";
  }
  if (u.origin !== base || u.pathname.startsWith("/api/")) return "/";
  // "/.//host" normalises to "//host", which a browser reads as another site.
  if (u.pathname.startsWith("//")) return "/";
  return u.pathname + u.search + u.hash;
}
