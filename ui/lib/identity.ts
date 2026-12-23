// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Built-in Active Directory analyses (catalog shared by UI and API).
export type IdentityInBuiltAnalysis =
  | "find_all_domain_admins"
  | "shortest_path_to_domain_admins"
  | "users_with_dcsync"
  | "kerberoastable_to_da"
  | "domain_admin_sessions"
  | "asrep_roastable"
  | "unconstrained_delegation"
  | "privileged_pwd_never_expires";

/** Labels and descriptions are in lib/i18n (`analyses`). */
export interface AnalysisInfo {
  id: IdentityInBuiltAnalysis;
  severity: "Critical" | "High" | "Medium";
}

export const IDENTITY_ANALYSES: AnalysisInfo[] = [
  {
    id: "shortest_path_to_domain_admins",
    severity: "Critical",
  },
  {
    id: "find_all_domain_admins",
    severity: "High",
  },
  {
    id: "users_with_dcsync",
    severity: "Critical",
  },
  {
    id: "kerberoastable_to_da",
    severity: "Critical",
  },
  {
    id: "domain_admin_sessions",
    severity: "High",
  },
  {
    id: "asrep_roastable",
    severity: "High",
  },
  {
    id: "unconstrained_delegation",
    severity: "High",
  },
  {
    id: "privileged_pwd_never_expires",
    severity: "Medium",
  },
];

export function isIdentityAnalysis(id: string): id is IdentityInBuiltAnalysis {
  return IDENTITY_ANALYSES.some((a) => a.id === id);
}

// ---------------------------------------------------------------------------
// Tier Zero: principals that control the domain by design. Their rights over
// every object (GenericAll, WriteDacl, Owns...) are thousands of edges that
// say nothing an attacker can use: whoever holds them already owns the domain.

/** Well-known RIDs of Tier Zero principals in every domain. */
const TIER_ZERO_RIDS = new Set([
  "498", // Enterprise Read-only Domain Controllers
  "500", // Administrator
  "512", // Domain Admins
  "516", // Domain Controllers
  "518", // Schema Admins
  "519", // Enterprise Admins
  "526", // Key Admins
  "527", // Enterprise Key Admins
]);

/** Builtin groups (S-1-5-32-x) that are Tier Zero. */
const TIER_ZERO_BUILTIN = new Set([
  "544", // Administrators
  "548", // Account Operators
  "549", // Server Operators
  "550", // Print Operators
  "551", // Backup Operators
]);

export function isTierZero(objectid: unknown): boolean {
  if (typeof objectid !== "string") return false;
  const sid = objectid.toUpperCase();
  if (sid.endsWith("S-1-5-9")) return true; // Enterprise Domain Controllers
  const builtin = /S-1-5-32-(\d+)$/.exec(sid);
  if (builtin) return TIER_ZERO_BUILTIN.has(builtin[1]);
  const rid = /^S-1-5-21-\d+-\d+-\d+-(\d+)$/.exec(sid);
  return !!rid && TIER_ZERO_RIDS.has(rid[1]);
}

/** Relationships that describe structure or membership, kept even from Tier Zero. */
const STRUCTURAL = new Set(["MemberOf", "Contains", "HasSession", "TrustedBy", "GPLink", "SAME_AS"]);

/** True for a control right held by a Tier Zero principal (by design, not an attack path). */
export function isTierZeroControl(edgeLabel: string | undefined, startObjectId: unknown): boolean {
  return !STRUCTURAL.has(edgeLabel ?? "") && isTierZero(startObjectId);
}
