// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// AWS rules over the snapshots the hub ingests (collector/internal/aws).
// Pure functions, no I/O.

export interface AwsAccountRow {
  id: string;
  name: string;
  rootMfa: boolean | null;
  rootKeys: boolean | null;
  rootLastUsed: string;
  pwKnown: boolean;
  pwPresent: boolean;
  pwMinLength: number;
  pwComplexity: boolean;
}

export interface AwsUserRow {
  name: string;
  account: string;
  /** False when the credential report could not be read: the facts below are unknown. */
  report: boolean;
  password: boolean;
  mfa: boolean;
  passwordLastUsed: string;
  /** Per active access key: created or last rotated, and last used ("" = never). */
  keyRotated: string[];
  keyLastUsed: string[];
  admin: boolean;
  escalate: boolean;
  via: string[];
}

export interface AwsRoleRow {
  name: string;
  account: string;
  admin: boolean;
  escalate: boolean;
  anyone: boolean;
  /** Other AWS accounts the trust policy names. */
  trustAccounts: string[];
  externalId: boolean;
  serviceLinked: boolean;
}

export interface AwsInstanceRow {
  name: string;
  id: string;
  account: string;
  region: string;
  publicIp: string;
  imdsV1: boolean;
  /** Inbound rules open to 0.0.0.0/0 or ::/0, over all its security groups. */
  openPorts: string[];
  role: string;
  roleAdmin: boolean;
  /** Agent devices that are this instance (correlation). */
  devices: string[];
}

export interface AwsBucketRow {
  name: string;
  account: string;
  public: boolean | null;
  blockPublic: boolean | null;
}

/** Same list as collector/internal/aws AdminPorts. */
export const ADMIN_PORTS = [22, 23, 3389, 5985, 5986, 1433, 1521, 3306, 5432, 6379, 9200, 27017, 11211, 2375, 2379, 6443, 10250];

/** Admin ports an open rule exposes: "tcp/22", "tcp/0-65535" or "all". */
export function exposedAdminPorts(openPorts: string[]): number[] {
  const out = new Set<number>();
  for (const p of openPorts) {
    if (p === "all") return ADMIN_PORTS;
    const m = /^(tcp|6)\/(\d+)(?:-(\d+))?$/.exec(p);
    if (!m) continue;
    const from = Number(m[2]);
    const to = m[3] ? Number(m[3]) : from;
    for (const a of ADMIN_PORTS) if (a >= from && a <= to) out.add(a);
  }
  return [...out].sort((a, b) => a - b);
}

const DAY = 86_400_000;
/** Whole days from iso to now; Infinity when iso is empty. */
export const daysSince = (iso: string, now: number) => (iso ? Math.floor((now - Date.parse(iso)) / DAY) : Infinity);

export const OLD_KEY_DAYS = 90;
export const UNUSED_DAYS = 90;

export interface AwsAnalysis {
  rootNoMfa: AwsAccountRow[];
  rootKeys: AwsAccountRow[];
  consoleNoMfa: AwsUserRow[];
  /** "user: key age in days". */
  oldKeys: { user: string; days: number }[];
  unused: { user: string; what: "password" | "key"; days: number }[];
  privilegedUsers: AwsUserRow[];
  trustAnyone: AwsRoleRow[];
  /** Roles another account may assume (not one Itopsy collected). */
  trustExternal: AwsRoleRow[];
  openAdmin: { instance: AwsInstanceRow; ports: number[] }[];
  imdsV1: AwsInstanceRow[];
  publicBuckets: AwsBucketRow[];
  weakPasswordPolicy: AwsAccountRow[];
}

export function analyzeAws(
  d: { accounts: AwsAccountRow[]; users: AwsUserRow[]; roles: AwsRoleRow[]; instances: AwsInstanceRow[]; buckets: AwsBucketRow[] },
  now: number,
): AwsAnalysis {
  const known = new Set(d.accounts.map((a) => a.id));
  const reported = d.users.filter((u) => u.report);
  const oldKeys: AwsAnalysis["oldKeys"] = [];
  const unused: AwsAnalysis["unused"] = [];
  for (const u of reported) {
    u.keyRotated.forEach((r, i) => {
      const age = daysSince(r, now);
      if (r && age > OLD_KEY_DAYS) oldKeys.push({ user: u.name, days: age });
      const idle = daysSince(u.keyLastUsed[i] ?? "", now);
      // A key never used counts from its creation.
      const since = Number.isFinite(idle) ? idle : age;
      if (Number.isFinite(since) && since > UNUSED_DAYS) unused.push({ user: u.name, what: "key", days: since });
    });
    if (u.password) {
      const idle = daysSince(u.passwordLastUsed, now);
      if (Number.isFinite(idle) && idle > UNUSED_DAYS) unused.push({ user: u.name, what: "password", days: idle });
    }
  }
  const usersWithPassword = reported.filter((u) => u.password).map((u) => u.account);
  return {
    rootNoMfa: d.accounts.filter((a) => a.rootMfa === false),
    rootKeys: d.accounts.filter((a) => a.rootKeys === true),
    consoleNoMfa: reported.filter((u) => u.password && !u.mfa),
    oldKeys,
    unused,
    privilegedUsers: d.users.filter((u) => u.admin || u.escalate),
    trustAnyone: d.roles.filter((r) => r.anyone),
    trustExternal: d.roles.filter((r) => !r.serviceLinked && r.trustAccounts.some((a) => !known.has(a))),
    openAdmin: d.instances
      .filter((i) => i.publicIp)
      .map((instance) => ({ instance, ports: exposedAdminPorts(instance.openPorts) }))
      .filter((x) => x.ports.length > 0),
    imdsV1: d.instances.filter((i) => i.imdsV1),
    publicBuckets: d.buckets.filter((b) => b.public === true),
    weakPasswordPolicy: d.accounts.filter(
      (a) => a.pwKnown && usersWithPassword.includes(a.id) && (!a.pwPresent || a.pwMinLength < 14),
    ),
  };
}

/** Exposed to the internet: a public address and at least one open inbound rule. */
export const internetExposed = (i: AwsInstanceRow) => !!i.publicIp && i.openPorts.length > 0;
