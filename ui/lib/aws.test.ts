// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeAws, exposedAdminPorts, type AwsAccountRow, type AwsInstanceRow, type AwsRoleRow, type AwsUserRow } from "./aws.ts";

const now = Date.parse("2026-12-18T00:00:00Z");
const account = (o: Partial<AwsAccountRow> = {}): AwsAccountRow => ({
  id: "123456789012", name: "prod", rootMfa: true, rootKeys: false, rootLastUsed: "", pwKnown: true, pwPresent: true,
  pwMinLength: 14, pwComplexity: true, ...o,
});
const user = (o: Partial<AwsUserRow>): AwsUserRow => ({
  name: "U@1", account: "123456789012", report: true, password: false, mfa: false, passwordLastUsed: "",
  keyRotated: [], keyLastUsed: [], admin: false, escalate: false, via: [], ...o,
});
const role = (o: Partial<AwsRoleRow>): AwsRoleRow => ({
  name: "R@1", account: "123456789012", admin: false, escalate: false, anyone: false, trustAccounts: [], externalId: false,
  serviceLinked: false, ...o,
});
const inst = (o: Partial<AwsInstanceRow>): AwsInstanceRow => ({
  name: "web", id: "i-1", account: "123456789012", region: "eu-west-1", publicIp: "", imdsV1: false, openPorts: [],
  role: "", roleAdmin: false, devices: [], ...o,
});

test("admin ports in open rules", () => {
  assert.deepEqual(exposedAdminPorts(["tcp/443", "tcp/22"]), [22]);
  assert.deepEqual(exposedAdminPorts(["tcp/3000-3400"]), [3306, 3389]);
  assert.deepEqual(exposedAdminPorts(["udp/22", "icmp/-1"]), []);
  assert.equal(exposedAdminPorts(["all"]).length > 10, true);
});

test("analysis", () => {
  const a = analyzeAws(
    {
      accounts: [account({ rootMfa: false, rootKeys: true, pwPresent: false })],
      users: [
        user({ name: "ALICE@1", password: true, keyRotated: ["2022-03-04T00:00:00Z"], keyLastUsed: ["2026-12-01T00:00:00Z"], admin: true }),
        user({ name: "CI@1", keyRotated: ["2026-06-01T00:00:00Z"], keyLastUsed: [""], escalate: true }),
        user({ name: "BOB@1", password: true, mfa: true, passwordLastUsed: "2026-12-17T00:00:00Z" }),
        user({ name: "X@1", report: false, password: true }),
      ],
      roles: [role({ name: "OPEN@1", anyone: true }), role({ name: "AUDIT@1", trustAccounts: ["999988887777"] }), role({ name: "SELF@1", trustAccounts: ["123456789012"] })],
      instances: [inst({ publicIp: "203.0.113.10", openPorts: ["tcp/22", "tcp/443"], imdsV1: true }), inst({ id: "i-2", openPorts: ["all"] })],
      buckets: [{ name: "site", account: "123456789012", public: true, blockPublic: false }, { name: "logs", account: "123456789012", public: false, blockPublic: true }],
    },
    now,
  );
  assert.equal(a.rootNoMfa.length, 1);
  assert.equal(a.rootKeys.length, 1);
  assert.deepEqual(a.consoleNoMfa.map((u) => u.name), ["ALICE@1"]);
  assert.deepEqual(a.oldKeys.map((k) => k.user), ["ALICE@1", "CI@1"]);
  assert.deepEqual(a.unused.map((u) => `${u.user}:${u.what}`), ["CI@1:key"]); // never used, created 200 days ago
  assert.deepEqual(a.privilegedUsers.map((u) => u.name), ["ALICE@1", "CI@1"]);
  assert.deepEqual(a.trustAnyone.map((r) => r.name), ["OPEN@1"]);
  assert.deepEqual(a.trustExternal.map((r) => r.name), ["AUDIT@1"]);
  assert.deepEqual(a.openAdmin.map((x) => `${x.instance.id}:${x.ports}`), ["i-1:22"]); // i-2 has no public address
  assert.equal(a.imdsV1.length, 1);
  assert.deepEqual(a.publicBuckets.map((b) => b.name), ["site"]);
  assert.equal(a.weakPasswordPolicy.length, 1);
});
