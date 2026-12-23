// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { analyzeGcp, type GcpBindingRow, type GcpInstanceRow, type GcpServiceAccountRow } from "./gcp.ts";

const now = Date.parse("2026-12-18T00:00:00Z");
const b = (o: Partial<GcpBindingRow>): GcpBindingRow => ({
  member: "m", type: "user", domain: "example.com", edge: "GCPRole", role: "roles/viewer", resource: "prod", resourceKind: "project", conditional: false, ...o,
});
const inst = (o: Partial<GcpInstanceRow>): GcpInstanceRow => ({
  name: "vm", project: "prod", publicIps: [], openPorts: [], identityPrivileged: false, defaultSa: false, serviceAccounts: [], serialPort: false, devices: [], ...o,
});
const sa = (o: Partial<GcpServiceAccountRow>): GcpServiceAccountRow => ({
  email: "sa@prod.iam.gserviceaccount.com", project: "prod", privileged: false, via: [], userKeys: 0, keyCreated: [], disabled: false, default: false, ...o,
});

test("gcp analysis", () => {
  const data = {
    organizations: [{ name: "organizations/9", domain: "example.com" }],
    projects: [{ id: "prod" }],
    bindings: [
      b({ member: "allAuthenticatedUsers", type: "public", domain: "" }),
      b({ member: "allUsers", type: "public", domain: "", resourceKind: "serviceAccount" }), // on one account: not project-wide
      b({ member: "contractor@gmail.com", domain: "gmail.com", edge: "GCPOwner", role: "roles/owner" }),
      b({ member: "admin@example.com", edge: "GCPOwner", role: "roles/owner" }),
      b({ member: "partners@vendor.io", type: "group", domain: "vendor.io", edge: "GCPEditor", role: "roles/editor" }),
      b({ member: "dev@example.com", edge: "GCPCanImpersonate", role: "roles/iam.serviceAccountTokenCreator" }),
      b({ member: "devs@example.com", type: "group", edge: "GCPCanImpersonate", resourceKind: "serviceAccount" }),
    ],
    instances: [
      inst({ name: "web", publicIps: ["34.1.1.1"], openPorts: ["tcp/22", "tcp/443"], identityPrivileged: true, serialPort: true }),
      inst({ name: "app", publicIps: ["34.1.1.2"], openPorts: ["tcp/443"] }),
    ],
    serviceAccounts: [
      sa({ email: "1-compute@developer.gserviceaccount.com", default: true, privileged: true, userKeys: 1, keyCreated: ["2024-01-01T00:00:00Z"] }),
      sa({ email: "ci@prod.iam.gserviceaccount.com", userKeys: 1, keyCreated: ["2026-12-01T00:00:00Z"] }),
    ],
    buckets: [{ name: "pub", project: "prod", public: true, publicRoles: ["roles/storage.objectViewer (allUsers)"] }, { name: "unknown", project: "prod", public: null, publicRoles: [] }],
  };
  const a = analyzeGcp(data, now);
  assert.deepEqual(a.publicIam.map((x) => x.member), ["allAuthenticatedUsers"]);
  assert.deepEqual(a.externalPrivileged.map((x) => x.member), ["contractor@gmail.com", "partners@vendor.io"]);
  assert.deepEqual(a.broadImpersonation.map((x) => x.member), ["dev@example.com"]);
  assert.deepEqual(a.privilegedIdentityInstances.map((x) => x.name), ["web"]);
  assert.deepEqual(a.openAdmin.map((x) => `${x.instance.name}:${x.ports.join(",")}`), ["web:22"]);
  assert.deepEqual(a.publicBuckets.map((x) => x.name), ["pub"]);
  assert.deepEqual(a.privilegedKeys.map((x) => x.email), ["1-compute@developer.gserviceaccount.com"]);
  assert.deepEqual(a.oldKeys, [{ account: "1-compute@developer.gserviceaccount.com", days: 1082 }]);
  assert.deepEqual(a.defaultEditor.length, 1);
  assert.deepEqual(a.serialPort.map((x) => x.name), ["web"]);
  // Without an organization, only consumer accounts count as external.
  assert.deepEqual(analyzeGcp({ ...data, organizations: [] }, now).externalPrivileged.map((x) => x.member), ["contractor@gmail.com"]);
});
