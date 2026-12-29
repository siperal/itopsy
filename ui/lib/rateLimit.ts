// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
// Limits how many questions one IP address may ask the assistant. Kept in the
// memory of the server process: a restart clears it. Pure, no I/O.

export const WINDOW_MS = 10 * 60_000;
export const PAUSE_MS = 15 * 60_000;
const DEFAULT_LIMIT = 20;
const MAX_ADDRESSES = 10_000;

/** ITOPSY_AI_RATE_LIMIT: questions per address in WINDOW_MS, 0 = no limit. */
export function rateLimit(value: string | undefined): number {
  const n = Number(value?.trim() || DEFAULT_LIMIT);
  return Number.isInteger(n) && n >= 0 ? n : DEFAULT_LIMIT;
}

/**
 * The visitor's address. The last X-Forwarded-For entry is the one the reverse
 * proxy added; a client can invent those before it. Without a proxy, Next.js
 * fills the header from the connection.
 */
export function clientAddress(headers: Headers): string {
  const ip = (headers.get("x-forwarded-for") ?? "")
    .split(",")
    .at(-1)!
    .trim()
    .toLowerCase()
    .replace(/^::ffff:(?=\d+\.)/, "");
  if (!ip.includes(":")) return ip || "unknown";
  // One IPv6 customer has at least a /64, so count that as one address.
  const [head, tail] = ip.split("::");
  const groups = head ? head.split(":") : [];
  if (tail !== undefined) {
    const rest = tail ? tail.split(":") : [];
    while (groups.length + rest.length < 8) groups.push("0");
    groups.push(...rest);
  }
  return `${groups
    .slice(0, 4)
    .map((g) => g.replace(/^0+(?=.)/, ""))
    .join(":")}::/64`;
}

interface Entry {
  times: number[];
  pausedUntil: number;
}

export class RateLimiter {
  private entries = new Map<string, Entry>();
  private limit: number;

  constructor(limit: number) {
    this.limit = limit;
  }

  /**
   * Counts a request. Returns 0 if it may go on, else the milliseconds left of
   * the pause. Requests during a pause do not extend it.
   */
  hit(address: string, now = Date.now()): number {
    if (!this.limit) return 0;
    const e = this.entries.get(address) ?? { times: [], pausedUntil: 0 };
    if (e.pausedUntil > now) return e.pausedUntil - now;
    e.times = e.times.filter((t) => t > now - WINDOW_MS);
    // Re-insert, so that the map stays ordered by last use.
    this.entries.delete(address);
    this.entries.set(address, e);
    if (this.entries.size > MAX_ADDRESSES) this.prune(now);
    if (e.times.length >= this.limit) {
      e.times = [];
      e.pausedUntil = now + PAUSE_MS;
      return PAUSE_MS;
    }
    e.times.push(now);
    return 0;
  }

  private prune(now: number) {
    for (const [k, e] of this.entries) {
      if (e.pausedUntil <= now && !e.times.some((t) => t > now - WINDOW_MS))
        this.entries.delete(k);
    }
    // Still full: forget the addresses that have been quiet the longest.
    for (const k of this.entries.keys()) {
      if (this.entries.size <= MAX_ADDRESSES) break;
      this.entries.delete(k);
    }
  }
}
