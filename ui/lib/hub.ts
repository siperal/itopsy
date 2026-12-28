// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
// Server-side client for the Itopsy hub (central ingestion server).
export const HUB_URL = (process.env.ITOPSY_HUB_URL || "http://localhost:8090").replace(/\/$/, "");
const ADMIN_TOKEN = process.env.ITOPSY_ADMIN_TOKEN || "";

export function hubConfigured() {
  return ADMIN_TOKEN !== "";
}

export async function hubFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("Authorization", `Bearer ${ADMIN_TOKEN}`);
  return fetch(`${HUB_URL}${path}`, { ...init, headers, cache: "no-store", signal: init.signal ?? AbortSignal.timeout(60_000) });
}
