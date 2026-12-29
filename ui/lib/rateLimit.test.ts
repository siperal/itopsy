// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  clientAddress,
  PAUSE_MS,
  rateLimit,
  RateLimiter,
  WINDOW_MS,
} from "./rateLimit.ts";

const from = (xff: string) =>
  clientAddress(new Headers({ "x-forwarded-for": xff }));

test("too many questions pause the address for 15 minutes", () => {
  const l = new RateLimiter(3);
  for (let i = 0; i < 3; i++) assert.equal(l.hit("a", i), 0);
  assert.equal(l.hit("a", 10), PAUSE_MS);
  assert.equal(PAUSE_MS, 15 * 60_000);
  assert.equal(l.hit("b", 10), 0, "other addresses are not affected");
  assert.equal(
    l.hit("a", 1010),
    PAUSE_MS - 1000,
    "asking again does not extend the pause",
  );
  assert.equal(l.hit("a", 10 + PAUSE_MS), 0);
});

test("questions spread over time are not limited", () => {
  const l = new RateLimiter(2);
  for (let i = 0; i < 20; i++)
    assert.equal(l.hit("a", i * (WINDOW_MS / 2 + 1)), 0);
});

test("0 turns the limit off, invalid values mean the default", () => {
  const l = new RateLimiter(rateLimit("0"));
  for (let i = 0; i < 100; i++) assert.equal(l.hit("a", 1), 0);
  assert.equal(rateLimit("5"), 5);
  for (const v of [undefined, "", "x", "-1", "1.5"])
    assert.equal(rateLimit(v), 20, v);
});

test("the address is the one the proxy added", () => {
  assert.equal(from("6.6.6.6, 192.0.2.7"), "192.0.2.7");
  assert.equal(from("::ffff:192.0.2.7"), "192.0.2.7");
  assert.equal(from("2001:db8:1:2:aaaa::1"), from("2001:DB8:1:2:bbbb:0:0:9"));
  assert.notEqual(from("2001:db8:1:2::1"), from("2001:db8:1:3::1"));
  assert.equal(from("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(clientAddress(new Headers()), "unknown");
});
