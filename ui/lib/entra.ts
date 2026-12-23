// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Entra ID (Azure AD) rules over the AzureHound data the hub ingests
// (collector/internal/azure). Pure functions, no I/O.

/** A directory role held by a principal, directly or through a group. */
export interface EntraRoleRow {
  principal: string;
  type: "user" | "group" | "sp";
  role: string;
  template: string;
  /** The group the role comes through; "" when assigned directly. */
  via: string;
  guest: boolean;
  /** A user or group synced from on-premises Active Directory. */
  synced: boolean;
  enabled: boolean;
}

/** An owner of an application or service principal that holds a privileged role. */
export interface EntraOwnerRow {
  owner: string;
  target: string;
  roles: string[];
}

/**
 * Roles that control the tenant or can reach it (Tier 0 in Microsoft's
 * enterprise access model, plus roles that can take over privileged
 * accounts or applications). Matched by name, without "@TENANT".
 */
export const PRIVILEGED_ROLES = [
  "Global Administrator",
  "Privileged Role Administrator",
  "Privileged Authentication Administrator",
  "Hybrid Identity Administrator",
  "Partner Tier2 Support",
  "Application Administrator",
  "Cloud Application Administrator",
  "Security Administrator",
  "Conditional Access Administrator",
  "Authentication Administrator",
  "User Administrator",
  "Groups Administrator",
  "Intune Administrator",
  "Exchange Administrator",
  "SharePoint Administrator",
  "Domain Name Administrator",
  "External Identity Provider Administrator",
  "Directory Synchronization Accounts",
];

/** Role template ids that are the same in every tenant. */
export const GLOBAL_ADMIN_TEMPLATE = "62E90394-69F5-4237-9190-012177145E10";
export const PRIVILEGED_TEMPLATES = [GLOBAL_ADMIN_TEMPLATE, "E8611AB8-C189-46E8-94E1-60213AB1F814"];

const LOWER = new Set(PRIVILEGED_ROLES.map((r) => r.toLowerCase()));

/** "GLOBAL ADMINISTRATOR@CONTOSO.ONMICROSOFT.COM" → "GLOBAL ADMINISTRATOR". */
export const roleName = (name: string) => name.replace(/@[^@]*$/, "");

export function isPrivilegedRole(name: string, template = ""): boolean {
  return LOWER.has(roleName(name).toLowerCase()) || PRIVILEGED_TEMPLATES.includes(template.toUpperCase());
}

export const isGlobalAdmin = (r: Pick<EntraRoleRow, "role" | "template">) =>
  r.template.toUpperCase() === GLOBAL_ADMIN_TEMPLATE || roleName(r.role).toLowerCase() === "global administrator";

/** For the Cypher queries: lower-case role names. */
export const privilegedRoleNames = () => [...LOWER];

export interface EntraAnalysis {
  /** On-premises synced users with privileged roles: AD compromise reaches the cloud. */
  syncedPrivileged: EntraRoleRow[];
  /** Service principals with privileged roles. */
  spPrivileged: EntraRoleRow[];
  /** Guests with any directory role. */
  guestRoles: EntraRoleRow[];
  /** Users who are Global Administrators, directly or through groups. */
  globalAdmins: string[];
  /** Privileged roles held by disabled accounts. */
  disabledPrivileged: EntraRoleRow[];
}

const uniq = <T>(rows: T[], key: (r: T) => string) => {
  const seen = new Set<string>();
  return rows.filter((r) => (seen.has(key(r)) ? false : (seen.add(key(r)), true)));
};

export function analyzeEntra(rows: EntraRoleRow[]): EntraAnalysis {
  const priv = rows.filter((r) => isPrivilegedRole(r.role, r.template));
  const key = (r: EntraRoleRow) => `${r.principal}|${roleName(r.role)}`;
  return {
    syncedPrivileged: uniq(priv.filter((r) => r.type === "user" && r.synced && r.enabled), key),
    spPrivileged: uniq(priv.filter((r) => r.type === "sp"), key),
    guestRoles: uniq(rows.filter((r) => r.type === "user" && r.guest), key),
    globalAdmins: Array.from(new Set(rows.filter((r) => r.type === "user" && r.enabled && isGlobalAdmin(r)).map((r) => r.principal))),
    disabledPrivileged: uniq(priv.filter((r) => r.type !== "group" && !r.enabled), key),
  };
}

/** "ALICE@CORP.COM: Global Administrator (via CLOUD ADMINS@CORP)". */
export const describeRole = (r: EntraRoleRow, via: (g: string) => string) =>
  `${r.principal}: ${roleName(r.role)}${r.via ? ` (${via(r.via)})` : ""}`;
