// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Rule-based findings: turns the dataset into prioritised, actionable
// mitigation items. Pure functions, no I/O.
import type { Dataset, ServiceRow, VulnRow } from "./dataset";
import { messages } from "./i18n";
import { findingsEn, type FindingTexts } from "./i18n/findings.en";
import { findingsTr } from "./i18n/findings.tr";
import type { Lang } from "./i18n/lang";
import { aiServiceRule, isAiPackage, type AiServiceKind } from "./ai";
import { analyzeEntra, describeRole, isPrivilegedRole, roleName } from "./entra";
import { analyzeAws, internetExposed } from "./aws";
import { analyzeAzure, describeAssignment, vmExposed } from "./azure";
import { analyzeGcp, describeBinding, instanceExposed } from "./gcp";
import type { Severity } from "./nodes/vuln";

/** Titles, summaries and steps per language (lib/i18n/findings.*.ts). */
const TEXTS: Record<Lang, FindingTexts> = { en: findingsEn, tr: findingsTr };

export type FindingCategory =
  | "Attack path"
  | "Vulnerability"
  | "Exposure"
  | "Identity"
  | "License"
  | "Hygiene"
  | "AI"
  | "Cloud";

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  category: FindingCategory;
  layer: "/apps" | "/infra" | "/identity" | "/compliance" | "/agents";
  summary: string;
  affected: string[];
  remediation: string[];
  references?: string[];
  evidence?: string[];
}

export const SEVERITY_ORDER: Severity[] = [
  "Critical",
  "High",
  "Medium",
  "Low",
  "Negligible",
  "Unknown",
];
const rank = (s: Severity) => SEVERITY_ORDER.indexOf(s);
const maxSev = (a: Severity, b: Severity) => (rank(a) <= rank(b) ? a : b);

/** Compares dotted versions numerically ("4.18.0" > "4.17.21"). */
function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split(/[.+-]/);
  const pb = b.replace(/^v/, "").split(/[.+-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? "0";
    const y = pb[i] ?? "0";
    const nx = Number(x);
    const ny = Number(y);
    const c = Number.isNaN(nx) || Number.isNaN(ny) ? x.localeCompare(y) : nx - ny;
    if (c !== 0) return c;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// Vulnerabilities (Grype)
// ---------------------------------------------------------------------------

/** Finding that groups the low-severity packages. */
export const LOW_VULNS_ID = "vuln:low";
const vulnFindingId = (component: string, version: string) => `vuln:${component}@${version}`;

/**
 * Link to the mitigation of a vulnerable package. Low-severity packages share
 * one finding; the Mitigations page falls back to it when there is no own one.
 */
export function mitigationHref(c: { name: string; purl: string; version: string }): string {
  return `/mitigations#${encodeURIComponent(vulnFindingId(c.name || c.purl, c.version))}`;
}

function vulnerabilityFindings(vulns: VulnRow[], lang: Lang): Finding[] {
  const { vuln: t, lowVulns, vex: t2 } = TEXTS[lang];
  const { severity } = messages(lang);
  const byPkg = new Map<string, VulnRow[]>();
  for (const v of vulns) {
    const k = `${v.component}@${v.version}`;
    if (!byPkg.has(k)) byPkg.set(k, []);
    byPkg.get(k)!.push(v);
  }

  const out: Finding[] = [];
  const low: string[] = [];
  for (const [pkg, rows] of byPkg) {
    let sev: Severity = "Unknown";
    for (const r of rows) sev = maxSev(sev, r.severity);
    const kev = rows.some((r) => r.kev);
    if (kev) sev = "Critical";
    if (rank(sev) > rank("Medium")) {
      low.push(pkg);
      continue;
    }
    // Ascending, so the last entry is the version that fixes every advisory.
    const fixes = Array.from(new Set(rows.flatMap((r) => r.fixedIn.split(",").map((s) => s.trim())).filter(Boolean))).sort(compareVersions);
    const devices = Array.from(new Set(rows.flatMap((r) => r.devices)));
    const ids = Array.from(new Set(rows.map((r) => r.vuln)));
    const best = rows.reduce((a, b) => (b.cvss > a.cvss ? b : a));
    const fixable = fixes.length > 0;
    out.push({
      id: vulnFindingId(rows[0].component, rows[0].version),
      title: fixable
        ? t.upgrade(rows[0].component, rows[0].version, fixes[fixes.length - 1])
        : t.noFix(rows[0].component, rows[0].version),
      severity: sev,
      category: "Vulnerability",
      layer: "/apps",
      summary:
        t.summary(ids.length, `${ids.slice(0, 4).join(", ")}${ids.length > 4 ? ", …" : ""}`) +
        (best.description ? best.description.slice(0, 240) : "") +
        (kev ? t.kev : ""),
      affected: devices.length ? devices : [pkg],
      remediation: fixable ? t.fixSteps(rows[0].component, fixes) : t.noFixSteps,
      references: Array.from(new Set(rows.flatMap((r) => r.urls))).slice(0, 5),
      evidence: rows.map(
        (r) => `${r.vuln} [${severity[r.severity]}${r.cvss ? `, CVSS ${r.cvss.toFixed(1)}` : ""}]${r.vex === "under_investigation" ? t2.underInvestigation : ""}`,
      ),
    });
  }
  if (low.length) {
    out.push({
      id: LOW_VULNS_ID,
      title: lowVulns.title(low.length),
      severity: "Low",
      category: "Vulnerability",
      layer: "/apps",
      summary: lowVulns.summary,
      affected: low.slice(0, 50),
      remediation: lowVulns.remediation,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// AI infrastructure (nmap fingerprints, SBOM packages)
// ---------------------------------------------------------------------------

function aiFindings(d: Dataset, lang: Lang): Finding[] {
  const t = TEXTS[lang].ai;
  const { severity } = messages(lang);
  const out: Finding[] = [];
  const byKind = new Map<AiServiceKind, { rule: NonNullable<ReturnType<typeof aiServiceRule>>; hits: ServiceRow[] }>();
  for (const s of d.services) {
    const rule = aiServiceRule(s);
    if (!rule) continue;
    if (!byKind.has(rule.kind)) byKind.set(rule.kind, { rule, hits: [] });
    byKind.get(rule.kind)!.hits.push(s);
  }
  for (const [kind, { rule, hits }] of byKind) {
    const txt = t.services[kind];
    out.push({
      id: `ai:svc:${kind}`,
      title: txt.title,
      severity: rule.severity,
      category: "AI",
      layer: "/infra",
      summary: TEXTS[lang].serviceSummary(hits.length, new Set(hits.map((h) => h.host)).size, txt.why),
      affected: Array.from(new Set(hits.map((h) => `${h.host}:${h.port}/${h.protocol}`))),
      remediation: txt.fix,
      evidence: hits.map((h) => `${h.host}:${h.port} ${[h.name, h.product, h.version].filter(Boolean).join(" ")}`),
    });
  }

  const serious = d.vulns.filter((v) => (v.kev || SERIOUS.has(v.severity)) && isAiPackage(v.component));
  if (serious.length) {
    const pkgs = new Map<string, VulnRow[]>();
    for (const v of serious) {
      const k = `${v.component} ${v.version}`;
      if (!pkgs.has(k)) pkgs.set(k, []);
      pkgs.get(k)!.push(v);
    }
    const kev = serious.some((v) => v.kev);
    out.push({
      id: "ai:vulnerable-packages",
      title: t.vulnerable.title(pkgs.size),
      severity: kev || serious.some((v) => v.severity === "Critical") ? "Critical" : "High",
      category: "AI",
      layer: "/apps",
      summary: t.vulnerable.summary,
      affected: Array.from(new Set(serious.flatMap((v) => v.devices))).slice(0, 50),
      remediation: t.vulnerable.remediation,
      evidence: [...pkgs].map(([k, rows]) => {
        const ids = Array.from(new Set(rows.map((r) => `${r.vuln}${r.kev ? " (KEV)" : ""}`)));
        let sev: Severity = "Unknown";
        for (const r of rows) sev = maxSev(sev, r.severity);
        return `${k} [${severity[sev]}]: ${ids.slice(0, 5).join(", ")}${ids.length > 5 ? ", …" : ""}`;
      }),
    });
  }

  if (d.aiComponents.length) {
    const devices = Array.from(new Set(d.aiComponents.flatMap((c) => c.devices)));
    out.push({
      id: "ai:inventory",
      title: t.inventory.title(d.aiComponents.length, devices.length),
      severity: "Negligible",
      category: "AI",
      layer: "/apps",
      summary: t.inventory.summary,
      affected: devices.slice(0, 50),
      remediation: t.inventory.remediation,
      evidence: d.aiComponents.slice(0, 100).map((c) => `${c.name} ${c.version}: ${c.devices.slice(0, 5).join(", ")}${c.devices.length > 5 ? ", …" : ""}`),
    });
  }
  return out;
}

/** One informational finding listing what VEX statements suppressed. */
function vexFindings(suppressed: VulnRow[], lang: Lang): Finding[] {
  if (!suppressed.length) return [];
  const t = TEXTS[lang].vex;
  const sources = Array.from(new Set(suppressed.map((v) => v.vexSource).filter(Boolean)));
  return [
    {
      id: VEX_SUPPRESSED_ID,
      title: t.title(suppressed.length),
      severity: "Negligible",
      category: "Vulnerability",
      layer: "/apps",
      summary: t.summary + (sources.length ? ` (${sources.slice(0, 3).join(", ")}${sources.length > 3 ? ", …" : ""})` : ""),
      affected: Array.from(new Set(suppressed.map((v) => `${v.component}@${v.version}`))).slice(0, 50),
      remediation: t.remediation,
      evidence: suppressed
        .slice(0, 100)
        .map((v) => `${v.vuln} · ${v.component} ${v.version}: ${t.status[v.vex ?? ""] ?? v.vex}${v.vexJustification ? ` (${v.vexJustification})` : ""}`),
    },
  ];
}

export const VEX_SUPPRESSED_ID = "vuln:vex-suppressed";

// ---------------------------------------------------------------------------
// Network exposure (nmap)
// ---------------------------------------------------------------------------

interface ServiceRule {
  /** Its title, risk and fixes in lib/i18n/findings.*.ts. */
  key: keyof FindingTexts["services"];
  ports: number[];
  names: string[];
  severity: Severity;
}

const SERVICE_RULES: ServiceRule[] = [
  {
    key: "shell",
    ports: [23, 512, 513, 514],
    names: ["telnet", "rlogin", "rsh", "exec", "shell", "login"],
    severity: "High",
  },
  {
    key: "ftp",
    ports: [21, 69],
    names: ["ftp", "tftp"],
    severity: "Medium",
  },
  {
    key: "datastore",
    ports: [6379, 9200, 9300, 27017, 11211, 5984, 2375],
    names: ["redis", "elasticsearch", "mongodb", "memcache", "couchdb", "docker"],
    severity: "High",
  },
  {
    key: "database",
    ports: [3306, 5432, 1433, 1521],
    names: ["mysql", "postgresql", "ms-sql-s", "oracle"],
    severity: "Medium",
  },
  {
    key: "remote",
    ports: [3389, 5900, 5985, 5986],
    names: ["ms-wbt-server", "vnc", "wsman", "winrm"],
    severity: "Medium",
  },
  {
    key: "smb",
    ports: [445, 139],
    names: ["microsoft-ds", "netbios-ssn", "smb"],
    severity: "Medium",
  },
  {
    key: "snmp",
    ports: [161],
    names: ["snmp"],
    severity: "Medium",
  },
];

function ruleFor(s: ServiceRow): ServiceRule | undefined {
  return SERVICE_RULES.find((r) => r.ports.includes(s.port) || r.names.includes(s.name.toLowerCase()));
}

function exposureFindings(d: Dataset, lang: Lang): Finding[] {
  const t = TEXTS[lang];
  const out: Finding[] = [];
  for (const rule of SERVICE_RULES) {
    const hits = d.services.filter(
      (s) => rule.ports.includes(s.port) || rule.names.includes(s.name.toLowerCase()),
    );
    if (!hits.length) continue;
    out.push({
      id: `svc:${rule.ports[0]}`,
      title: t.services[rule.key].title,
      severity: rule.severity,
      category: "Exposure",
      layer: "/infra",
      summary: t.serviceSummary(hits.length, new Set(hits.map((h) => h.host)).size, t.services[rule.key].why),
      affected: Array.from(new Set(hits.map((h) => `${h.host}:${h.port}/${h.protocol}`))),
      remediation: t.services[rule.key].fix,
      evidence: hits.map((h) => `${h.host}:${h.port} ${[h.name, h.product, h.version].filter(Boolean).join(" ")}`),
    });
  }
  // SMB signing (nmap smb2-security-mode): relay targets.
  const unsigned = d.smbHosts.filter((h) => h.signing !== "required");
  if (unsigned.length) {
    const daHosts = new Set(
      d.daSessions.flatMap((s) => d.machineLinks.filter((l) => l.computer === s.computer).flatMap((l) => l.hosts)),
    );
    const onPath = unsigned.some((h) => daHosts.has(h.host));
    out.push({
      id: "svc:smb-signing",
      title: t.smbSigning.title,
      severity: onPath ? "High" : "Medium",
      category: "Exposure",
      layer: "/infra",
      summary: t.smbSigning.summary(unsigned.length) + (onPath ? t.smbSigning.onPath : ""),
      affected: unsigned.map((h) => h.host),
      remediation: t.smbSigning.remediation,
      evidence: unsigned.map((h) => `${h.host}: ${h.signing}`),
    });
  }
  // Services without version information cannot be checked for CVEs.
  const unknown = d.services.filter((s) => !s.product);
  if (unknown.length >= 3) {
    out.push({
      id: "svc:unidentified",
      title: t.unidentified.title,
      severity: "Low",
      category: "Hygiene",
      layer: "/infra",
      summary: t.unidentified.summary(unknown.length),
      affected: unknown.map((s) => `${s.host}:${s.port}`).slice(0, 50),
      remediation: t.unidentified.remediation,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Active Directory (RustHound / BloodHound)
// ---------------------------------------------------------------------------

const BUILTIN = /^(KRBTGT|GUEST|DEFAULTACCOUNT|WDAGUTILITYACCOUNT)@/i;

/** AWS (Itopsy AWS snapshots): account, IAM, network and storage misconfigurations. */
function awsFindings(d: Dataset, lang: Lang): Finding[] {
  const aws = d.aws;
  if (!aws || !aws.accounts.length) return [];
  const t = TEXTS[lang].aws;
  const a = analyzeAws(aws, Date.parse(d.generatedAt) || Date.now());
  const out: Finding[] = [];
  const add = (f: Omit<Finding, "category" | "layer"> & { category?: FindingCategory }) =>
    out.push({ category: "Cloud", layer: "/infra", ...f });
  const acct = (x: { name: string; id: string }) => (x.name === x.id ? x.id : `${x.name} (${x.id})`);
  const uniq = (xs: string[]) => Array.from(new Set(xs));

  if (a.rootNoMfa.length)
    add({ id: "aws:root-mfa", title: t.rootMfa.title, severity: "Critical", summary: t.rootMfa.summary(a.rootNoMfa.length), affected: a.rootNoMfa.map(acct), remediation: t.rootMfa.remediation });
  if (a.rootKeys.length)
    add({ id: "aws:root-keys", title: t.rootKeys.title, severity: "Critical", summary: t.rootKeys.summary(a.rootKeys.length), affected: a.rootKeys.map(acct), remediation: t.rootKeys.remediation });
  if (a.trustAnyone.length)
    add({ id: "aws:role-trust-anyone", title: t.trustAnyone.title, severity: "Critical", summary: t.trustAnyone.summary(a.trustAnyone.length), affected: a.trustAnyone.map((r) => r.name), remediation: t.trustAnyone.remediation });

  // Cross-layer: a vulnerable machine (agent SBOM) that is an internet-facing instance.
  const exposed = aws.instances.filter(internetExposed);
  const evidence: string[] = [];
  const hit: string[] = [];
  let kev = false;
  for (const i of exposed) {
    const vulns = d.vulns.filter((v) => (v.kev || SERIOUS.has(v.severity)) && v.devices.some((x) => i.devices.includes(x)));
    if (!vulns.length) continue;
    kev ||= vulns.some((v) => v.kev);
    hit.push(i.name === i.id ? i.id : `${i.name} (${i.id})`);
    const ids = uniq(vulns.map((v) => `${v.vuln}${v.kev ? " (KEV)" : ""}`));
    evidence.push(t.exposedVulnerable.entry(i.name, `${ids.slice(0, 5).join(", ")}${ids.length > 5 ? ", …" : ""}`));
  }
  if (hit.length)
    add({ id: "path:aws-exposed-vulnerable", category: "Attack path", title: t.exposedVulnerable.title, severity: "Critical", summary: t.exposedVulnerable.summary(hit.length), affected: hit, remediation: t.exposedVulnerable.remediation, evidence });

  if (a.openAdmin.length)
    add({
      id: "aws:open-admin-ports", title: t.openAdmin.title, severity: "High", summary: t.openAdmin.summary(a.openAdmin.length),
      affected: a.openAdmin.map((x) => x.instance.name), remediation: t.openAdmin.remediation,
      evidence: a.openAdmin.slice(0, 100).map((x) => t.openAdmin.entry(`${x.instance.name} (${x.instance.publicIp})`, x.ports.join(", "))),
    });
  if (a.consoleNoMfa.length)
    add({ id: "aws:console-no-mfa", title: t.consoleNoMfa.title, severity: "High", summary: t.consoleNoMfa.summary(a.consoleNoMfa.length), affected: a.consoleNoMfa.map((u) => u.name), remediation: t.consoleNoMfa.remediation });
  if (a.publicBuckets.length)
    add({ id: "aws:public-buckets", title: t.publicBuckets.title, severity: "High", summary: t.publicBuckets.summary(a.publicBuckets.length), affected: a.publicBuckets.map((b) => b.name), remediation: t.publicBuckets.remediation });
  if (a.trustExternal.length) {
    const known = new Set(aws.accounts.map((x) => x.id));
    add({
      id: "aws:role-trust-external", title: t.trustExternal.title,
      severity: a.trustExternal.some((r) => (r.admin || r.escalate) && !r.externalId) ? "High" : "Medium",
      summary: t.trustExternal.summary(a.trustExternal.length), affected: a.trustExternal.map((r) => r.name), remediation: t.trustExternal.remediation,
      evidence: a.trustExternal.slice(0, 100).map((r) => t.trustExternal.entry(r.name, r.trustAccounts.filter((x) => !known.has(x)).join(", "), r.admin || r.escalate, r.externalId)),
    });
  }
  if (a.imdsV1.length) {
    const risky = a.imdsV1.some((i) => i.role && internetExposed(i));
    add({ id: "aws:imdsv1", title: t.imds.title, severity: risky ? "High" : "Medium", summary: t.imds.summary(a.imdsV1.length), affected: a.imdsV1.map((i) => i.name), remediation: t.imds.remediation });
  }
  if (a.privilegedUsers.length)
    add({
      id: "aws:privileged-users", title: t.privilegedUsers.title, severity: "Medium", summary: t.privilegedUsers.summary(a.privilegedUsers.length),
      affected: a.privilegedUsers.map((u) => u.name), remediation: t.privilegedUsers.remediation,
      evidence: a.privilegedUsers.slice(0, 100).map((u) => t.privilegedUsers.entry(u.name, u.admin, u.via.join(", "))),
    });
  if (a.oldKeys.length)
    add({
      id: "aws:old-access-keys", title: t.oldKeys.title, severity: "Medium", summary: t.oldKeys.summary(a.oldKeys.length),
      affected: uniq(a.oldKeys.map((k) => k.user)), remediation: t.oldKeys.remediation,
      evidence: a.oldKeys.slice(0, 100).map((k) => t.oldKeys.entry(k.user, k.days)),
    });
  if (a.weakPasswordPolicy.length)
    add({ id: "aws:password-policy", title: t.passwordPolicy.title, severity: "Medium", summary: t.passwordPolicy.summary(a.weakPasswordPolicy.length), affected: a.weakPasswordPolicy.map(acct), remediation: t.passwordPolicy.remediation });
  if (a.unused.length)
    add({
      id: "aws:unused-credentials", title: t.unused.title, severity: "Low", summary: t.unused.summary(a.unused.length),
      affected: uniq(a.unused.map((u) => u.user)), remediation: t.unused.remediation,
      evidence: a.unused.slice(0, 100).map((u) => t.unused.entry(u.user, u.what, u.days)),
    });
  return out;
}

/** Azure resources: who controls the subscriptions, and what is open. */
function azureFindings(d: Dataset, lang: Lang): Finding[] {
  const az = d.azure;
  if (!az || !az.subscriptions.length) return [];
  const t = TEXTS[lang].azure;
  const a = analyzeAzure(az);
  const out: Finding[] = [];
  const add = (f: Omit<Finding, "category" | "layer"> & { category?: FindingCategory }) =>
    out.push({ category: "Cloud", layer: "/infra", ...f });
  const uniq = (xs: string[]) => Array.from(new Set(xs));

  // Cross-layer: a vulnerable machine (agent SBOM) that is an internet-facing VM.
  const evidence: string[] = [];
  const hit: string[] = [];
  for (const v of az.vms.filter(vmExposed)) {
    const vulns = d.vulns.filter((x) => (x.kev || SERIOUS.has(x.severity)) && x.devices.some((dev) => v.devices.includes(dev)));
    if (!vulns.length) continue;
    hit.push(v.name);
    const ids = uniq(vulns.map((x) => `${x.vuln}${x.kev ? " (KEV)" : ""}`));
    evidence.push(t.exposedVulnerable.entry(v.name, `${ids.slice(0, 5).join(", ")}${ids.length > 5 ? ", …" : ""}`));
  }
  if (hit.length)
    add({ id: "path:azure-exposed-vulnerable", category: "Attack path", title: t.exposedVulnerable.title, severity: "Critical", summary: t.exposedVulnerable.summary(hit.length), affected: hit, remediation: t.exposedVulnerable.remediation, evidence });

  if (a.privilegedIdentityVMs.length)
    add({
      id: "azure:vm-privileged-identity", title: t.vmIdentity.title,
      severity: a.privilegedIdentityVMs.some(vmExposed) ? "Critical" : "High",
      summary: t.vmIdentity.summary(a.privilegedIdentityVMs.length), affected: a.privilegedIdentityVMs.map((v) => v.name), remediation: t.vmIdentity.remediation,
      evidence: a.privilegedIdentityVMs.slice(0, 100).map((v) => t.vmIdentity.entry(v.name, v.identityRoles.join(", "), vmExposed(v))),
    });
  if (a.riskyPrivileged.length)
    add({
      id: "azure:privileged-sp-guest", title: t.riskyPrivileged.title, severity: "High",
      summary: t.riskyPrivileged.summary(uniq(a.riskyPrivileged.map((r) => r.principal)).length),
      affected: uniq(a.riskyPrivileged.map((r) => r.principal)), remediation: t.riskyPrivileged.remediation,
      evidence: a.riskyPrivileged.slice(0, 100).map(describeAssignment),
    });
  if (a.syncedOwners.length)
    add({
      id: "azure:synced-owners", title: t.syncedOwners.title, severity: "High",
      summary: t.syncedOwners.summary(uniq(a.syncedOwners.map((r) => r.principal)).length),
      affected: uniq(a.syncedOwners.map((r) => r.principal)), remediation: t.syncedOwners.remediation,
      evidence: a.syncedOwners.slice(0, 100).map(describeAssignment),
    });
  if (a.openAdmin.length)
    add({
      id: "azure:open-admin-ports", title: t.openAdmin.title, severity: "High", summary: t.openAdmin.summary(a.openAdmin.length),
      affected: a.openAdmin.map((x) => x.vm.name), remediation: t.openAdmin.remediation,
      evidence: a.openAdmin.slice(0, 100).map((x) => t.openAdmin.entry(`${x.vm.name} (${x.vm.publicIps.join(", ")})`, x.ports.join(", "))),
    });
  if (a.publicBlob.length)
    add({ id: "azure:storage-public-blob", title: t.publicBlob.title, severity: "High", summary: t.publicBlob.summary(a.publicBlob.length), affected: a.publicBlob.map((s) => s.name), remediation: t.publicBlob.remediation });
  if (a.manyOwners.length)
    add({
      id: "azure:owner-count", title: t.manyOwners.title, severity: "Medium", summary: t.manyOwners.summary(a.manyOwners.length),
      affected: a.manyOwners.map((x) => x.subscription), remediation: t.manyOwners.remediation,
      evidence: a.manyOwners.map((x) => t.manyOwners.entry(x.subscription, x.owners.length)),
    });
  if (a.storageOpenNetwork.length)
    add({ id: "azure:storage-open-network", title: t.storageNetwork.title, severity: "Medium", summary: t.storageNetwork.summary(a.storageOpenNetwork.length), affected: a.storageOpenNetwork.map((s) => s.name), remediation: t.storageNetwork.remediation });
  if (a.storageWeakTransport.length)
    add({
      id: "azure:storage-weak-transport", title: t.storageTransport.title, severity: "Medium", summary: t.storageTransport.summary(a.storageWeakTransport.length),
      affected: a.storageWeakTransport.map((s) => s.name), remediation: t.storageTransport.remediation,
      evidence: a.storageWeakTransport.map((s) => t.storageTransport.entry(s.name, s.httpsOnly === false, s.minTls)),
    });
  if (a.vaultOpenNetwork.length)
    add({ id: "azure:keyvault-open-network", title: t.vaultNetwork.title, severity: "Medium", summary: t.vaultNetwork.summary(a.vaultOpenNetwork.length), affected: a.vaultOpenNetwork.map((k) => k.name), remediation: t.vaultNetwork.remediation });
  if (a.vaultNoPurge.length)
    add({ id: "azure:keyvault-purge-protection", title: t.vaultPurge.title, severity: "Low", summary: t.vaultPurge.summary(a.vaultNoPurge.length), affected: a.vaultNoPurge.map((k) => k.name), remediation: t.vaultPurge.remediation });
  return out;
}

/** GCP: who controls the projects, and what is open. */
function gcpFindings(d: Dataset, lang: Lang): Finding[] {
  const g = d.gcp;
  if (!g || !g.projects.length) return [];
  const t = TEXTS[lang].gcp;
  const a = analyzeGcp(g, Date.parse(d.generatedAt) || Date.now());
  const out: Finding[] = [];
  const add = (f: Omit<Finding, "category" | "layer"> & { category?: FindingCategory }) =>
    out.push({ category: "Cloud", layer: "/infra", ...f });
  const uniq = (xs: string[]) => Array.from(new Set(xs));

  // Cross-layer: a vulnerable machine (agent SBOM) that is an internet-facing instance.
  const evidence: string[] = [];
  const hit: string[] = [];
  for (const i of g.instances.filter(instanceExposed)) {
    const vulns = d.vulns.filter((x) => (x.kev || SERIOUS.has(x.severity)) && x.devices.some((dev) => i.devices.includes(dev)));
    if (!vulns.length) continue;
    hit.push(i.name);
    const ids = uniq(vulns.map((x) => `${x.vuln}${x.kev ? " (KEV)" : ""}`));
    evidence.push(t.exposedVulnerable.entry(i.name, `${ids.slice(0, 5).join(", ")}${ids.length > 5 ? ", …" : ""}`));
  }
  if (hit.length)
    add({ id: "path:gcp-exposed-vulnerable", category: "Attack path", title: t.exposedVulnerable.title, severity: "Critical", summary: t.exposedVulnerable.summary(hit.length), affected: hit, remediation: t.exposedVulnerable.remediation, evidence });

  if (a.publicIam.length)
    add({
      id: "gcp:public-iam", title: t.publicIam.title, severity: "Critical", summary: t.publicIam.summary(uniq(a.publicIam.map((b) => b.resource)).length),
      affected: uniq(a.publicIam.map((b) => b.resource)), remediation: t.publicIam.remediation, evidence: a.publicIam.slice(0, 100).map(describeBinding),
    });
  if (a.privilegedIdentityInstances.length)
    add({
      id: "gcp:instance-privileged-identity", title: t.instanceIdentity.title,
      severity: a.privilegedIdentityInstances.some(instanceExposed) ? "Critical" : "High",
      summary: t.instanceIdentity.summary(a.privilegedIdentityInstances.length), affected: a.privilegedIdentityInstances.map((i) => i.name),
      remediation: t.instanceIdentity.remediation,
      evidence: a.privilegedIdentityInstances.slice(0, 100).map((i) => t.instanceIdentity.entry(i.name, i.serviceAccounts.join(", "), instanceExposed(i))),
    });
  if (a.externalPrivileged.length)
    add({
      id: "gcp:external-privileged", title: t.externalPrivileged.title, severity: "High",
      summary: t.externalPrivileged.summary(uniq(a.externalPrivileged.map((b) => b.member)).length),
      affected: uniq(a.externalPrivileged.map((b) => b.member)), remediation: t.externalPrivileged.remediation,
      evidence: a.externalPrivileged.slice(0, 100).map(describeBinding),
    });
  if (a.openAdmin.length)
    add({
      id: "gcp:open-admin-ports", title: t.openAdmin.title, severity: "High", summary: t.openAdmin.summary(a.openAdmin.length),
      affected: a.openAdmin.map((x) => x.instance.name), remediation: t.openAdmin.remediation,
      evidence: a.openAdmin.slice(0, 100).map((x) => t.openAdmin.entry(`${x.instance.name} (${x.instance.publicIps.join(", ")})`, x.ports.join(", "))),
    });
  if (a.publicBuckets.length)
    add({
      id: "gcp:public-buckets", title: t.publicBuckets.title, severity: "High", summary: t.publicBuckets.summary(a.publicBuckets.length),
      affected: a.publicBuckets.map((b) => b.name), remediation: t.publicBuckets.remediation,
      evidence: a.publicBuckets.slice(0, 100).map((b) => `${b.name}: ${b.publicRoles.join(", ")}`),
    });
  if (a.privilegedKeys.length)
    add({ id: "gcp:privileged-sa-keys", title: t.privilegedKeys.title, severity: "High", summary: t.privilegedKeys.summary(a.privilegedKeys.length), affected: a.privilegedKeys.map((s) => s.email), remediation: t.privilegedKeys.remediation });
  if (a.broadImpersonation.length)
    add({
      id: "gcp:broad-impersonation", title: t.impersonation.title, severity: "Medium",
      summary: t.impersonation.summary(uniq(a.broadImpersonation.map((b) => b.member)).length),
      affected: uniq(a.broadImpersonation.map((b) => b.member)), remediation: t.impersonation.remediation,
      evidence: a.broadImpersonation.slice(0, 100).map(describeBinding),
    });
  if (a.defaultEditor.length)
    add({ id: "gcp:default-sa-editor", title: t.defaultEditor.title, severity: "Medium", summary: t.defaultEditor.summary(a.defaultEditor.length), affected: a.defaultEditor.map((s) => s.email), remediation: t.defaultEditor.remediation });
  if (a.oldKeys.length)
    add({
      id: "gcp:old-sa-keys", title: t.oldKeys.title, severity: "Medium", summary: t.oldKeys.summary(a.oldKeys.length),
      affected: uniq(a.oldKeys.map((k) => k.account)), remediation: t.oldKeys.remediation,
      evidence: a.oldKeys.slice(0, 100).map((k) => t.oldKeys.entry(k.account, k.days)),
    });
  if (a.serialPort.length)
    add({ id: "gcp:serial-port", title: t.serialPort.title, severity: "Low", summary: t.serialPort.summary(a.serialPort.length), affected: a.serialPort.map((i) => i.name), remediation: t.serialPort.remediation });
  return out;
}

/** Entra ID (AzureHound): who can control the tenant, and how. */
function entraFindings(d: Dataset, lang: Lang): Finding[] {
  const t = TEXTS[lang].entra;
  const rows = d.entraRoles ?? [];
  if (!rows.length) return [];
  const a = analyzeEntra(rows);
  const out: Finding[] = [];
  const show = (r: Parameters<typeof describeRole>[0]) => describeRole(r, t.via);
  const base = { category: "Identity" as const, layer: "/identity" as const };

  if (a.syncedPrivileged.length) {
    out.push({
      ...base,
      id: "entra:synced-privileged",
      title: t.synced.title,
      severity: a.syncedPrivileged.some((r) => roleName(r.role).toLowerCase() === "global administrator") ? "Critical" : "High",
      summary: t.synced.summary(new Set(a.syncedPrivileged.map((r) => r.principal)).size),
      affected: Array.from(new Set(a.syncedPrivileged.map((r) => r.principal))),
      remediation: t.synced.remediation,
      evidence: a.syncedPrivileged.slice(0, 100).map(show),
    });
  }
  if (a.spPrivileged.length) {
    out.push({
      ...base,
      id: "entra:sp-privileged",
      title: t.sp.title,
      severity: "High",
      summary: t.sp.summary(new Set(a.spPrivileged.map((r) => r.principal)).size),
      affected: Array.from(new Set(a.spPrivileged.map((r) => r.principal))),
      remediation: t.sp.remediation,
      evidence: a.spPrivileged.slice(0, 100).map(show),
    });
  }
  const owners = d.entraOwners ?? [];
  if (owners.length) {
    out.push({
      ...base,
      id: "entra:privileged-app-owners",
      title: t.owners.title,
      severity: owners.some((o) => o.roles.some((r) => r.toLowerCase() === "global administrator" || r.toLowerCase() === "privileged role administrator"))
        ? "Critical"
        : "High",
      summary: t.owners.summary(new Set(owners.map((o) => o.owner)).size),
      affected: Array.from(new Set(owners.map((o) => o.owner))),
      remediation: t.owners.remediation,
      evidence: owners.slice(0, 100).map((o) => t.owners.entry(o.owner, o.target, o.roles.join(", "))),
    });
  }
  if (a.guestRoles.length) {
    out.push({
      ...base,
      id: "entra:guest-roles",
      title: t.guests.title,
      severity: a.guestRoles.some((r) => isPrivilegedRole(r.role, r.template)) ? "High" : "Medium",
      summary: t.guests.summary(new Set(a.guestRoles.map((r) => r.principal)).size),
      affected: Array.from(new Set(a.guestRoles.map((r) => r.principal))),
      remediation: t.guests.remediation,
      evidence: a.guestRoles.slice(0, 100).map(show),
    });
  }
  if (a.globalAdmins.length > 5) {
    out.push({
      ...base,
      id: "entra:global-admin-count",
      title: t.globalAdmins.title,
      severity: "Medium",
      summary: t.globalAdmins.summary(a.globalAdmins.length),
      affected: a.globalAdmins,
      remediation: t.globalAdmins.remediation,
    });
  }
  if (a.disabledPrivileged.length) {
    out.push({
      ...base,
      id: "entra:disabled-privileged",
      title: t.disabled.title,
      severity: "Low",
      summary: t.disabled.summary(new Set(a.disabledPrivileged.map((r) => r.principal)).size),
      affected: Array.from(new Set(a.disabledPrivileged.map((r) => r.principal))),
      remediation: t.disabled.remediation,
      evidence: a.disabledPrivileged.slice(0, 100).map(show),
    });
  }
  return out;
}

function identityFindings(d: Dataset, lang: Lang): Finding[] {
  const t = TEXTS[lang];
  const out: Finding[] = [];
  const enabled = d.adUsers.filter((u) => u.enabled && !BUILTIN.test(u.name));

  if (d.dcsync.length) {
    out.push({
      id: "ad:dcsync",
      title: t.dcsync.title,
      severity: "Critical",
      category: "Identity",
      layer: "/identity",
      summary: t.dcsync.summary(d.dcsync.length),
      affected: d.dcsync,
      remediation: t.dcsync.remediation,
    });
  }

  const kerberoastable = enabled.filter((u) => u.hasspn);
  if (kerberoastable.length) {
    const toDA = new Set(d.kerberoastableToDA);
    // Count only the accounts listed here (the path query also returns disabled ones).
    const withPath = kerberoastable.filter((u) => toDA.has(u.name)).length;
    const critical = withPath > 0;
    out.push({
      id: "ad:kerberoast",
      title: t.kerberoast.title,
      severity: critical ? "Critical" : "High",
      category: "Identity",
      layer: "/identity",
      summary: 
        t.kerberoast.summary(kerberoastable.length) +
        (critical ? t.kerberoast.withPath(withPath, kerberoastable.length) : ""),
      affected: kerberoastable.map((u) => u.name),
      remediation: t.kerberoast.remediation,
    });
  }

  const asrep = enabled.filter((u) => u.dontreqpreauth);
  if (asrep.length) {
    out.push({
      id: "ad:asrep",
      title: t.asrep.title,
      severity: "High",
      category: "Identity",
      layer: "/identity",
      summary: t.asrep.summary(asrep.length),
      affected: asrep.map((u) => u.name),
      remediation: t.asrep.remediation,
    });
  }

  const delegation = d.adComputers.filter((c) => c.unconstraineddelegation && !c.isdc && !/^(DC|.*-DC)\d*\./i.test(c.name));
  if (delegation.length) {
    out.push({
      id: "ad:unconstrained",
      title: t.unconstrained.title,
      severity: "High",
      category: "Identity",
      layer: "/identity",
      summary: t.unconstrained.summary(delegation.length),
      affected: delegation.map((c) => c.name),
      remediation: t.unconstrained.remediation,
    });
  }

  const daSessions = d.daSessions.filter(
    (s) => !d.adComputers.find((c) => c.name === s.computer && c.isdc),
  );
  if (daSessions.length) {
    // Security controls on the computers where the credentials sit.
    const computers = Array.from(new Set(daSessions.map((s) => s.computer)));
    const ctl = computers.map((name) => controlsOf(d, name));
    const weak = ctl.some((c) => c.laps === false && c.signing !== "" && c.signing !== "required");
    out.push({
      id: "ad:da-sessions",
      title: t.daSessions.title,
      severity: weak ? "Critical" : "High",
      category: "Identity",
      layer: "/identity",
      summary: t.daSessions.summary(computers.length) + (weak ? t.controls.weak : ""),
      affected: daSessions.map((s) => t.userOn(s.user, s.computer)),
      remediation: t.daSessions.remediation,
      evidence: ctl.filter((c) => c.known).map((c) => t.controls.evidence(c.name, !!c.laps, c.signing)),
    });
  }

  if (d.daMembers.length > 5) {
    out.push({
      id: "ad:da-count",
      title: t.daCount.title,
      severity: "Medium",
      category: "Identity",
      layer: "/identity",
      summary: t.daCount.summary(d.daMembers.length),
      affected: d.daMembers,
      remediation: t.daCount.remediation,
    });
  }

  const privNoExpire = enabled.filter((u) => u.admincount && u.pwdneverexpires);
  if (privNoExpire.length) {
    out.push({
      id: "ad:priv-pwd",
      title: t.privPwd.title,
      severity: "Medium",
      category: "Identity",
      layer: "/identity",
      summary: t.privPwd.summary(privNoExpire.length),
      affected: privNoExpire.map((u) => u.name),
      remediation: t.privPwd.remediation,
    });
  }

  const noPwd = enabled.filter((u) => u.passwordnotreqd);
  if (noPwd.length) {
    out.push({
      id: "ad:pwdnotreqd",
      title: t.pwdNotReqd.title,
      severity: "Medium",
      category: "Identity",
      layer: "/identity",
      summary: t.pwdNotReqd.summary(noPwd.length),
      affected: noPwd.map((u) => u.name),
      remediation: t.pwdNotReqd.remediation,
    });
  }

  const ninetyDays = Date.now() / 1000 - 90 * 86400;
  const stale = enabled.filter((u) => u.lastlogontimestamp > 0 && u.lastlogontimestamp < ninetyDays);
  if (stale.length) {
    out.push({
      id: "ad:stale",
      title: t.staleAccounts.title,
      severity: "Low",
      category: "Hygiene",
      layer: "/identity",
      summary: t.staleAccounts.summary(stale.length),
      affected: stale.map((u) => u.name),
      remediation: t.staleAccounts.remediation,
    });
  }

  const noLaps = d.adComputers.filter((c) => c.enabled && !c.haslaps && !c.isdc);
  if (noLaps.length && d.adComputers.length) {
    // Without LAPS, one local admin password often opens every machine:
    // worse where Domain Admin credentials sit in memory.
    const onPath = noLaps.some((c) => daSessions.some((s) => s.computer === c.name));
    out.push({
      id: "ad:laps",
      title: t.laps.title,
      severity: onPath ? "Medium" : "Low",
      category: "Hygiene",
      layer: "/identity",
      summary: t.laps.summary(noLaps.length) + (onPath ? t.controls.lapsOnPath : ""),
      affected: noLaps.map((c) => c.name),
      remediation: t.laps.remediation,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Across layers: AD computers linked to scanned machines (correlate.Run)
// ---------------------------------------------------------------------------

const SERIOUS = new Set<string>(["Critical", "High"]);

/** LAPS (AD) and SMB signing (nmap) of an AD computer; unknown parts are undefined / "". */
function controlsOf(d: Dataset, computer: string) {
  const c = d.adComputers.find((x) => x.name === computer);
  const hosts = d.machineLinks.filter((l) => l.computer === computer).flatMap((l) => l.hosts);
  const signings = d.smbHosts.filter((h) => hosts.includes(h.host)).map((h) => h.signing);
  // The weakest policy among the machine's addresses.
  const signing = ["disabled", "enabled", "required"].find((s) => signings.includes(s)) ?? "";
  return { name: computer, laps: c?.haslaps, signing, known: !!c || signing !== "" };
}

function correlationFindings(d: Dataset, lang: Lang): Finding[] {
  if (!d.machineLinks.length) return [];
  const t = TEXTS[lang];
  const out: Finding[] = [];
  const link = new Map(d.machineLinks.map((l) => [l.computer, l]));
  const seriousOn = (devices: string[]) =>
    d.vulns.filter((v) => (v.kev || SERIOUS.has(v.severity)) && v.devices.some((x) => devices.includes(x)));

  // 1. Domain Admin credentials sit in memory on a machine an attacker can
  //    break into with a known vulnerability.
  const exposedDA: string[] = [];
  const machines = new Set<string>();
  const evidence: string[] = [];
  let kev = false;
  for (const s of d.daSessions) {
    const l = link.get(s.computer);
    if (!l) continue;
    const vulns = seriousOn(l.devices);
    if (!vulns.length) continue;
    kev ||= vulns.some((v) => v.kev);
    exposedDA.push(t.userOn(s.user, s.computer));
    machines.add(s.computer);
    const ids = Array.from(new Set(vulns.map((v) => v.vuln)));
    evidence.push(`${s.computer}: ${ids.slice(0, 5).join(", ")}${ids.length > 5 ? ", …" : ""}`);
  }
  if (exposedDA.length) {
    out.push({
      id: "path:da-on-vulnerable",
      title: t.daOnVulnerable.title,
      severity: "Critical",
      category: "Attack path",
      layer: "/identity",
      summary: t.daOnVulnerable.summary(machines.size, kev),
      affected: exposedDA,
      evidence,
      remediation: t.daOnVulnerable.remediation,
    });
  }

  // 2. Domain controllers that expose risky services or carry known
  //    vulnerabilities: every compromise of a DC is a domain compromise.
  const dcHits: string[] = [];
  const dcEvidence: string[] = [];
  for (const c of d.adComputers.filter((x) => x.isdc)) {
    const l = link.get(c.name);
    if (!l) continue;
    const svc = d.services.filter((s) => l.hosts.includes(s.host) && ruleFor(s));
    const vulns = seriousOn(l.devices);
    if (!svc.length && !vulns.length) continue;
    dcHits.push(c.name);
    for (const s of svc) dcEvidence.push(`${c.name} ${s.host}:${s.port} ${t.services[ruleFor(s)!.key].title}`);
    if (vulns.length) dcEvidence.push(`${c.name}: ${t.dcExposed.vulns(new Set(vulns.map((v) => v.vuln)).size)}`);
  }
  if (dcHits.length) {
    out.push({
      id: "path:dc-exposed",
      title: t.dcExposed.title,
      severity: "Critical",
      category: "Attack path",
      layer: "/infra",
      summary: t.dcExposed.summary(dcHits.length),
      affected: dcHits,
      evidence: dcEvidence,
      remediation: t.dcExposed.remediation,
    });
  }

  // 3. Unconstrained delegation on a machine that is also reachable through
  //    a risky service: coerce authentication, then steal tickets.
  const deleg = d.adComputers.filter((c) => c.unconstraineddelegation && !c.isdc);
  const delegHits = deleg.filter((c) => {
    const l = link.get(c.name);
    return l && d.services.some((s) => l.hosts.includes(s.host) && ruleFor(s));
  });
  if (delegHits.length) {
    out.push({
      id: "path:delegation-exposed",
      title: t.delegationExposed.title,
      severity: "High",
      category: "Attack path",
      layer: "/identity",
      summary: t.delegationExposed.summary(delegHits.length),
      affected: delegHits.map((c) => c.name),
      remediation: t.delegationExposed.remediation,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Licenses (SPDX)
// ---------------------------------------------------------------------------

const COPYLEFT = /\b(AGPL|GPL|SSPL|EUPL|OSL|CPAL)\b/i;

function licenseFindings(d: Dataset, lang: Lang): Finding[] {
  const t = TEXTS[lang];
  const out: Finding[] = [];
  const strong = d.licenses.filter((l) => COPYLEFT.test(l.license) && !/LGPL/i.test(l.license));
  if (strong.length) {
    out.push({
      id: "lic:copyleft",
      title: t.copyleft.title,
      severity: "Medium",
      category: "License",
      layer: "/compliance",
      summary: t.copyleft.summary(strong.reduce((a, b) => a + b.packages, 0)),
      affected: strong.map((l) => `${l.license} (${l.packages})`),
      remediation: t.copyleft.remediation,
    });
  }
  const unknown = d.licenses.find((l) => l.license === "NOASSERTION" || l.license === "");
  const total = d.licenses.reduce((a, b) => a + b.packages, 0);
  if (unknown && total && unknown.packages / total > 0.2) {
    out.push({
      id: "lic:unknown",
      title: t.noLicense.title,
      severity: "Low",
      category: "License",
      layer: "/compliance",
      summary: t.noLicense.summary(unknown.packages, total, Math.round((100 * unknown.packages) / total)),
      affected: [],
      remediation: t.noLicense.remediation,
    });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Collection hygiene
// ---------------------------------------------------------------------------

function hygieneFindings(d: Dataset, lang: Lang): Finding[] {
  const t = TEXTS[lang];
  const out: Finding[] = [];
  // Domain computers no agent reports on: their software and vulnerabilities are unknown.
  if (d.devices.length && d.adComputers.length) {
    const covered = new Set(d.machineLinks.filter((l) => l.devices.length).map((l) => l.computer));
    const blind = d.adComputers.filter((c) => c.enabled && !covered.has(c.name));
    if (blind.length) {
      out.push({
        id: "agent:coverage",
        title: t.coverage.title,
        severity: "Low",
        category: "Hygiene",
        layer: "/agents",
        summary: t.coverage.summary(blind.length, d.adComputers.length),
        affected: blind.map((c) => c.name).slice(0, 100),
        remediation: t.coverage.remediation,
      });
    }
  }
  const weekAgo = Date.now() - 7 * 86400_000;
  const stale = d.devices.filter((x) => x.lastIngest && Date.parse(x.lastIngest) < weekAgo);
  if (!stale.length) return out;
  return [
    ...out,
    {
      id: "agent:stale",
      title: t.staleDevices.title,
      severity: "Low",
      category: "Hygiene",
      layer: "/agents",
      summary: t.staleDevices.summary(stale.length),
      affected: stale.map((x) => x.id),
      remediation: t.staleDevices.remediation,
    },
  ];
}

export function computeFindings(d: Dataset, lang: Lang): Finding[] {
  return [
    ...correlationFindings(d, lang),
    ...vulnerabilityFindings(d.vulns, lang),
    ...vexFindings(d.suppressedVulns ?? [], lang),
    ...aiFindings(d, lang),
    ...exposureFindings(d, lang),
    ...identityFindings(d, lang),
    ...entraFindings(d, lang),
    ...awsFindings(d, lang),
    ...azureFindings(d, lang),
    ...gcpFindings(d, lang),
    ...licenseFindings(d, lang),
    ...hygieneFindings(d, lang),
  ].sort((a, b) => rank(a.severity) - rank(b.severity) || b.affected.length - a.affected.length);
}
