// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// GCP rules over the snapshots the hub ingests (collector/internal/gcp).
// Pure functions, no I/O.

import { exposedAdminPorts } from "./aws.ts";

/** One IAM binding: a member, its role and the policy holder. */
export interface GcpBindingRow {
  member: string;
  /** user | group | sa | domain | public | principal */
  type: string;
  /** The member's email domain (users and groups). */
  domain: string;
  /** GCPOwner, GCPEditor, GCPIAMAdmin, GCPCanImpersonate or GCPRole. */
  edge: string;
  role: string;
  resource: string;
  /** organization | folder | project | serviceAccount */
  resourceKind: string;
  conditional: boolean;
}

export interface GcpInstanceRow {
  name: string;
  project: string;
  publicIps: string[];
  /** What reaches it from the internet through the firewall rules: "tcp/22", "all"… */
  openPorts: string[];
  /** Runs as a privileged service account with the cloud-platform scope. */
  identityPrivileged: boolean;
  defaultSa: boolean;
  serviceAccounts: string[];
  serialPort: boolean;
  /** Agent devices that are this instance (correlation). */
  devices: string[];
}

export interface GcpServiceAccountRow {
  email: string;
  project: string;
  privileged: boolean;
  via: string[];
  userKeys: number;
  keyCreated: string[];
  disabled: boolean;
  default: boolean;
}

export interface GcpBucketRow {
  name: string;
  project: string;
  /** null when the bucket's IAM policy could not be read. */
  public: boolean | null;
  publicRoles: string[];
}

export interface GcpData {
  organizations: { name: string; domain: string }[];
  projects: { id: string }[];
  bindings: GcpBindingRow[];
  instances: GcpInstanceRow[];
  serviceAccounts: GcpServiceAccountRow[];
  buckets: GcpBucketRow[];
}

export const EMPTY_GCP: GcpData = { organizations: [], projects: [], bindings: [], instances: [], serviceAccounts: [], buckets: [] };

export const PRIVILEGED_EDGES = new Set(["GCPOwner", "GCPEditor", "GCPIAMAdmin"]);
/** Consumer Google accounts: never part of a company's organization. */
const CONSUMER = new Set(["gmail.com", "googlemail.com"]);
export const OLD_KEY_DAYS = 90;
const DAY = 86_400_000;

export const instanceExposed = (i: GcpInstanceRow) => i.publicIps.length > 0 && i.openPorts.length > 0;

export interface GcpAnalysis {
  /** Bindings to allUsers / allAuthenticatedUsers on an organization, folder or project. */
  publicIam: GcpBindingRow[];
  /** Users and groups outside the organization's domains with owner, editor or IAM admin roles. */
  externalPrivileged: GcpBindingRow[];
  /** Members that may act as every service account of a project, folder or organization. */
  broadImpersonation: GcpBindingRow[];
  privilegedIdentityInstances: GcpInstanceRow[];
  openAdmin: { instance: GcpInstanceRow; ports: number[] }[];
  publicBuckets: GcpBucketRow[];
  /** Privileged service accounts with user-managed keys. */
  privilegedKeys: GcpServiceAccountRow[];
  oldKeys: { account: string; days: number }[];
  /** Default service accounts that kept their Editor role. */
  defaultEditor: GcpServiceAccountRow[];
  serialPort: GcpInstanceRow[];
}

export function analyzeGcp(d: GcpData, now: number): GcpAnalysis {
  const orgDomains = new Set(d.organizations.map((o) => o.domain.toLowerCase()).filter(Boolean));
  const external = (b: GcpBindingRow) =>
    (b.type === "user" || b.type === "group") && !!b.domain && (orgDomains.size ? !orgDomains.has(b.domain) : CONSUMER.has(b.domain));
  const oldKeys: GcpAnalysis["oldKeys"] = [];
  for (const sa of d.serviceAccounts) {
    for (const c of sa.keyCreated) {
      const days = c ? Math.floor((now - Date.parse(c)) / DAY) : 0;
      if (days > OLD_KEY_DAYS) oldKeys.push({ account: sa.email, days });
    }
  }
  return {
    publicIam: d.bindings.filter((b) => b.type === "public" && b.resourceKind !== "serviceAccount"),
    externalPrivileged: d.bindings.filter((b) => PRIVILEGED_EDGES.has(b.edge) && external(b)),
    broadImpersonation: d.bindings.filter((b) => b.edge === "GCPCanImpersonate" && b.resourceKind !== "serviceAccount" && !b.conditional),
    privilegedIdentityInstances: d.instances.filter((i) => i.identityPrivileged),
    openAdmin: d.instances
      .filter((i) => i.publicIps.length > 0)
      .map((instance) => ({ instance, ports: exposedAdminPorts(instance.openPorts) }))
      .filter((x) => x.ports.length > 0),
    publicBuckets: d.buckets.filter((b) => b.public === true),
    privilegedKeys: d.serviceAccounts.filter((s) => s.privileged && !s.disabled && s.userKeys > 0),
    oldKeys,
    defaultEditor: d.serviceAccounts.filter((s) => s.default && s.privileged && !s.disabled),
    serialPort: d.instances.filter((i) => i.serialPort),
  };
}

/** "contractor@gmail.com: roles/owner on prod-app-1". */
export const describeBinding = (b: GcpBindingRow) => `${b.member}: ${b.role} on ${b.resource}${b.conditional ? " (conditional)" : ""}`;
