// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeEntra, isPrivilegedRole, roleName, type EntraRoleRow } from "./entra.ts";

const row = (o: Partial<EntraRoleRow>): EntraRoleRow => ({
  principal: "X", type: "user", role: "GLOBAL ADMINISTRATOR@CORP", template: "", via: "",
  guest: false, synced: false, enabled: true, ...o,
});

test("privileged roles by name or template", () => {
  assert.equal(roleName("GLOBAL ADMINISTRATOR@CORP.ONMICROSOFT.COM"), "GLOBAL ADMINISTRATOR");
  assert.ok(isPrivilegedRole("PRIVILEGED ROLE ADMINISTRATOR@CORP"));
  assert.ok(isPrivilegedRole("Renamed@CORP", "62e90394-69f5-4237-9190-012177145e10"));
  assert.ok(!isPrivilegedRole("MESSAGE CENTER READER@CORP"));
  assert.ok(!isPrivilegedRole("Global Administrator Lite@CORP"));
});

test("analysis", () => {
  const a = analyzeEntra([
    row({ principal: "ALICE@CORP.COM", synced: true, via: "CLOUD ADMINS@CORP" }),
    row({ principal: "ALICE@CORP.COM", synced: true }), // same role twice: one entry
    row({ principal: "BOT@CORP", type: "sp" }),
    row({ principal: "BOB#EXT#@CORP.COM", guest: true, role: "MESSAGE CENTER READER@CORP" }),
    row({ principal: "OLD@CORP.COM", enabled: false }),
    row({ principal: "CLOUD ADMINS@CORP", type: "group", synced: true }),
  ]);
  assert.deepEqual(a.syncedPrivileged.map((r) => r.principal), ["ALICE@CORP.COM"]);
  assert.deepEqual(a.spPrivileged.map((r) => r.principal), ["BOT@CORP"]);
  assert.deepEqual(a.guestRoles.map((r) => r.principal), ["BOB#EXT#@CORP.COM"]);
  assert.deepEqual(a.globalAdmins, ["ALICE@CORP.COM"]);
  assert.deepEqual(a.disabledPrivileged.map((r) => r.principal), ["OLD@CORP.COM"]);
});
