// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { warningText, type Dataset } from "./dataset";
import { computeFindings, Finding, SEVERITY_ORDER } from "./findings";
import type { Lang } from "./i18n/lang";
import type { Severity } from "./nodes/vuln";

export interface Insights {
  source: Dataset["source"];
  generatedAt: string;
  counts: Record<string, number>;
  devices: Dataset["devices"];
  vulnSeverity: Record<Severity, number>;
  kevCount: number;
  topPackages: { component: string; version: string; vulns: number; severity: Severity }[];
  topPorts: { port: number; name: string; hosts: number }[];
  findingsBySeverity: Record<Severity, number>;
  findingsByCategory: Record<string, number>;
  topFindings: Finding[];
  identity: { users: number; enabled: number; domainAdmins: number; kerberoastable: number; asrep: number; dcsync: number; daSessions: number };
  licenses: Dataset["licenses"];
  warnings: string[];
}

const zero = (): Record<Severity, number> =>
  Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0])) as Record<Severity, number>;

export function buildInsights(d: Dataset, lang: Lang): Insights {
  const findings = computeFindings(d, lang);

  const vulnSeverity = zero();
  const seen = new Set<string>();
  for (const v of d.vulns) {
    if (seen.has(v.vuln)) continue;
    seen.add(v.vuln);
    vulnSeverity[v.severity]++;
  }

  const pkgs = new Map<string, Insights["topPackages"][number]>();
  for (const v of d.vulns) {
    const k = `${v.component}@${v.version}`;
    const p = pkgs.get(k) ?? { component: v.component, version: v.version, vulns: 0, severity: "Unknown" as Severity };
    p.vulns++;
    if (SEVERITY_ORDER.indexOf(v.severity) < SEVERITY_ORDER.indexOf(p.severity)) p.severity = v.severity;
    pkgs.set(k, p);
  }

  const ports = new Map<number, { port: number; name: string; hosts: Set<string> }>();
  for (const s of d.services) {
    const p = ports.get(s.port) ?? { port: s.port, name: s.name, hosts: new Set<string>() };
    p.hosts.add(s.host);
    ports.set(s.port, p);
  }

  const findingsBySeverity = zero();
  const findingsByCategory: Record<string, number> = {};
  for (const f of findings) {
    findingsBySeverity[f.severity]++;
    findingsByCategory[f.category] = (findingsByCategory[f.category] ?? 0) + 1;
  }

  const enabled = d.adUsers.filter((u) => u.enabled);
  return {
    source: d.source,
    generatedAt: d.generatedAt,
    counts: d.counts,
    devices: d.devices,
    vulnSeverity,
    kevCount: new Set(d.vulns.filter((v) => v.kev).map((v) => v.vuln)).size,
    topPackages: [...pkgs.values()]
      .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || b.vulns - a.vulns)
      .slice(0, 8),
    topPorts: [...ports.values()]
      .map((p) => ({ port: p.port, name: p.name, hosts: p.hosts.size }))
      .sort((a, b) => b.hosts - a.hosts || a.port - b.port)
      .slice(0, 8),
    findingsBySeverity,
    findingsByCategory,
    topFindings: findings.slice(0, 6),
    identity: {
      users: d.adUsers.length,
      enabled: enabled.length,
      domainAdmins: d.daMembers.length,
      kerberoastable: enabled.filter((u) => u.hasspn).length,
      asrep: enabled.filter((u) => u.dontreqpreauth).length,
      dcsync: d.dcsync.length,
      daSessions: d.daSessions.length,
    },
    licenses: d.licenses.slice(0, 10),
    warnings: d.warnings.map((w) => warningText(w, lang)),
  };
}
