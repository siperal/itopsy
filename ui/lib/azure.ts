// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Azure resource rules over the snapshots the hub ingests (collector/internal/azurerm).
// Pure functions, no I/O.

import { exposedAdminPorts } from "./aws.ts";

/** One role assignment: a principal, its role and where it applies. */
export interface AzRbacRow {
  principal: string;
  /** user | group | sp | unknown */
  type: string;
  guest: boolean;
  synced: boolean;
  /** Not (yet) collected from Entra ID: only its object id is known. */
  stub: boolean;
  /** Relationship type: AZOwner, AZContributor, AZUserAccessAdministrator, … */
  edge: string;
  role: string;
  scope: string;
  /** tenant | managementGroup | subscription | resourceGroup | resource */
  scopeKind: string;
  subscription: string;
}

export interface AzVmRow {
  name: string;
  id: string;
  subscription: string;
  publicIps: string[];
  /** What reaches the public addresses through the NSGs: "tcp/22", "all"… */
  openPorts: string[];
  /** Roles of its managed identities, as "Owner on Production". */
  identityRoles: string[];
  identityPrivileged: boolean;
  /** Agent devices that are this VM (correlation). */
  devices: string[];
}

export interface AzStorageRow {
  name: string;
  subscription: string;
  blobPublic: boolean | null;
  publicNetwork: string;
  defaultAction: string;
  httpsOnly: boolean | null;
  minTls: string;
}

export interface AzKeyVaultRow {
  name: string;
  subscription: string;
  purgeProtection: boolean | null;
  softDelete: boolean | null;
  publicNetwork: string;
  defaultAction: string;
}

export interface AzureData {
  subscriptions: { name: string; id: string }[];
  rbac: AzRbacRow[];
  vms: AzVmRow[];
  storage: AzStorageRow[];
  keyVaults: AzKeyVaultRow[];
}

export const EMPTY_AZURE: AzureData = { subscriptions: [], rbac: [], vms: [], storage: [], keyVaults: [] };

/** Roles that control what they apply to (or who may use it). */
export const CONTROL_EDGES = new Set(["AZOwner", "AZContributor", "AZUserAccessAdministrator"]);
const BROAD_SCOPES = new Set(["tenant", "managementGroup", "subscription"]);
/** Microsoft's recommendation: at most three Owners per subscription. */
export const MAX_OWNERS = 3;

export const vmExposed = (v: AzVmRow) => v.publicIps.length > 0 && v.openPorts.length > 0;
const weakTls = (v: string) => /^TLS1_[01]$/i.test(v);
/** Reachable from any network: public access on and no firewall that denies by default. */
const openNetwork = (publicNetwork: string, defaultAction: string) =>
  publicNetwork.toLowerCase() !== "disabled" && defaultAction.toLowerCase() !== "deny";

export interface AzureAnalysis {
  /** Service principals and guests with Owner/Contributor/UAA at subscription scope or above. */
  riskyPrivileged: AzRbacRow[];
  /** Accounts synced from AD with Owner or User Access Administrator at subscription scope or above. */
  syncedOwners: AzRbacRow[];
  /** Subscriptions with more than MAX_OWNERS direct Owner assignments. */
  manyOwners: { subscription: string; owners: string[] }[];
  privilegedIdentityVMs: AzVmRow[];
  openAdmin: { vm: AzVmRow; ports: number[] }[];
  publicBlob: AzStorageRow[];
  storageOpenNetwork: AzStorageRow[];
  storageWeakTransport: AzStorageRow[];
  vaultNoPurge: AzKeyVaultRow[];
  vaultOpenNetwork: AzKeyVaultRow[];
}

export function analyzeAzure(d: AzureData): AzureAnalysis {
  const broadControl = d.rbac.filter((r) => CONTROL_EDGES.has(r.edge) && BROAD_SCOPES.has(r.scopeKind));
  const owners = new Map<string, Set<string>>();
  for (const r of d.rbac) {
    if (r.edge !== "AZOwner" || r.scopeKind !== "subscription") continue;
    if (!owners.has(r.scope)) owners.set(r.scope, new Set());
    owners.get(r.scope)!.add(r.principal);
  }
  return {
    riskyPrivileged: broadControl.filter((r) => r.type === "sp" || r.guest),
    syncedOwners: broadControl.filter((r) => r.synced && r.edge !== "AZContributor"),
    manyOwners: [...owners]
      .filter(([, p]) => p.size > MAX_OWNERS)
      .map(([subscription, p]) => ({ subscription, owners: [...p].sort() })),
    privilegedIdentityVMs: d.vms.filter((v) => v.identityPrivileged),
    openAdmin: d.vms
      .filter((v) => v.publicIps.length > 0)
      .map((vm) => ({ vm, ports: exposedAdminPorts(vm.openPorts) }))
      .filter((x) => x.ports.length > 0),
    publicBlob: d.storage.filter((s) => s.blobPublic === true),
    storageOpenNetwork: d.storage.filter((s) => openNetwork(s.publicNetwork, s.defaultAction)),
    storageWeakTransport: d.storage.filter((s) => s.httpsOnly === false || weakTls(s.minTls)),
    vaultNoPurge: d.keyVaults.filter((k) => k.purgeProtection !== true),
    vaultOpenNetwork: d.keyVaults.filter((k) => openNetwork(k.publicNetwork, k.defaultAction)),
  };
}

/** "Owner on Production (subscription)". */
export const describeAssignment = (r: AzRbacRow) => `${r.principal}: ${r.role || r.edge.replace(/^AZ/, "")} on ${r.scope} (${r.scopeKind})`;
