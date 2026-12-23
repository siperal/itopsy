// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeAzure, type AzKeyVaultRow, type AzRbacRow, type AzStorageRow, type AzVmRow } from "./azure.ts";

const ra = (o: Partial<AzRbacRow>): AzRbacRow => ({
  principal: "P", type: "user", guest: false, synced: false, stub: false, edge: "AZOwner", role: "Owner",
  scope: "Production", scopeKind: "subscription", subscription: "Production", ...o,
});
const vm = (o: Partial<AzVmRow>): AzVmRow => ({
  name: "vm", id: "/x", subscription: "Production", publicIps: [], openPorts: [], identityRoles: [], identityPrivileged: false, devices: [], ...o,
});
const sa = (o: Partial<AzStorageRow>): AzStorageRow => ({
  name: "sa", subscription: "Production", blobPublic: false, publicNetwork: "Disabled", defaultAction: "Deny", httpsOnly: true, minTls: "TLS1_2", ...o,
});
const kv = (o: Partial<AzKeyVaultRow>): AzKeyVaultRow => ({
  name: "kv", subscription: "Production", purgeProtection: true, softDelete: true, publicNetwork: "Disabled", defaultAction: "Deny", ...o,
});

test("azure analysis", () => {
  const a = analyzeAzure({
    subscriptions: [{ name: "Production", id: "s" }],
    rbac: [
      ra({ principal: "DEPLOY", type: "sp" }),
      ra({ principal: "GUEST", guest: true, edge: "AZContributor", role: "Contributor" }),
      ra({ principal: "GUEST", guest: true, edge: "AZRBACRole", role: "Reader" }), // not control
      ra({ principal: "OPS", type: "group", edge: "AZOwner", scope: "prod-rg", scopeKind: "resourceGroup" }), // narrow scope
      ra({ principal: "ALICE", synced: true }),
      ra({ principal: "BOB", synced: true, edge: "AZContributor" }), // synced Contributor: not an owner
      ra({ principal: "U1" }), ra({ principal: "U2" }),
      ra({ principal: "MGMT-SP", type: "sp", edge: "AZUserAccessAdministrator", scope: "corp-root", scopeKind: "managementGroup" }),
    ],
    vms: [
      vm({ name: "web", publicIps: ["20.0.0.1"], openPorts: ["tcp/22", "tcp/443"], identityPrivileged: true }),
      vm({ name: "app", publicIps: ["20.0.0.2"], openPorts: ["tcp/443"] }),
      vm({ name: "basic", publicIps: ["20.0.0.3"], openPorts: ["all"] }),
      vm({ name: "inner", openPorts: [] }),
    ],
    storage: [sa({ name: "pub", blobPublic: true, publicNetwork: "Enabled", defaultAction: "Allow", minTls: "TLS1_0" }), sa({ name: "http", httpsOnly: false }), sa({ name: "ok" })],
    keyVaults: [kv({ name: "nopurge", purgeProtection: null, publicNetwork: "", defaultAction: "" }), kv({ name: "ok" })],
  });
  assert.deepEqual(a.riskyPrivileged.map((r) => r.principal), ["DEPLOY", "GUEST", "MGMT-SP"]);
  assert.deepEqual(a.syncedOwners.map((r) => r.principal), ["ALICE"]);
  assert.deepEqual(a.manyOwners, [{ subscription: "Production", owners: ["ALICE", "DEPLOY", "U1", "U2"] }]);
  assert.deepEqual(a.privilegedIdentityVMs.map((v) => v.name), ["web"]);
  assert.deepEqual(a.openAdmin.map((x) => `${x.vm.name}:${x.ports.includes(22)}`), ["web:true", "basic:true"]);
  assert.deepEqual(a.publicBlob.map((s) => s.name), ["pub"]);
  assert.deepEqual(a.storageOpenNetwork.map((s) => s.name), ["pub"]);
  assert.deepEqual(a.storageWeakTransport.map((s) => s.name), ["pub", "http"]);
  assert.deepEqual(a.vaultNoPurge.map((k) => k.name), ["nopurge"]);
  assert.deepEqual(a.vaultOpenNetwork.map((k) => k.name), ["nopurge"]);
});
