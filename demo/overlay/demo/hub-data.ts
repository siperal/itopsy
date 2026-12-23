// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Sample hub state for the Agents, Tools, Changes, Integrations and MCP pages.
// Times are relative to the visit, so the demo never looks abandoned. Names
// match the sample graphs in ui/mock.
import type { ToolState, CatalogTool, ToolsResponse } from "@/components/ToolCard";
import { loadDataset } from "@/lib/dataset";
import { computeFindings, type Finding } from "@/lib/findings";
import { SEVERITY_COLOR, type Severity } from "@/lib/nodes/vuln";
import { inventoryCounts } from "@/lib/snapshots";
import type { ConnectorStatus, IntegrationsResponse, IntegrationView, ReportStatus, Ticket } from "@/lib/tickets";
import catalog from "./tools-catalog.json";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const loaded = Date.now();
/** ISO time, that many milliseconds before the page was loaded. */
const ago = (ms: number) => new Date(loaded - ms).toISOString();

// --------------------------------------------------------- agents and jobs ---

const DEVICE = "ws-demo01";
const VERSIONS: Record<string, string> = { syft: "v1.38.0", grype: "v0.104.0", rusthound: "v2.4.4", azurehound: "v2.8.1", peass: "20261201" };

export const agents = () => [
  {
    device: DEVICE,
    remote: "192.168.0.106",
    agentVersion: "v0.1.0",
    firstSeen: ago(21 * DAY),
    lastSeen: ago(2 * HOUR),
    lastJob: "demo-agent-1",
    lastStatus: "done",
    uploads: 21,
    tools: { syft: VERSIONS.syft, grype: VERSIONS.grype },
  },
];

type Result = { source: string; status: "ok" | "skipped" | "error"; detail?: string; durationMs: number };
const ok = (source: string, durationMs: number, detail?: string): Result => ({ source, status: "ok", detail, durationMs });

const agentJob = (n: number) => ({
  id: `demo-agent-${n}`,
  kind: "agent",
  device: DEVICE,
  remote: "192.168.0.106",
  agentVersion: "v0.1.0",
  status: "done",
  bytes: 1_843_200 + n * 7_311,
  created: ago((n - 1) * DAY + 2 * HOUR),
  finished: ago((n - 1) * DAY + 2 * HOUR - 14_000),
  summary: { device: DEVICE, results: [ok("cyclonedx", 5210), ok("spdx", 6120), ok("nmap", 340, "hosts=4 services=11 skipped=0"), ok("correlate", 95)] },
});

const importJob = (source: string, hours: number, bytes: number, results: Result[]) => ({
  id: `demo-import-${source}`,
  kind: "import",
  source,
  status: "done",
  bytes,
  created: ago(hours * HOUR),
  finished: ago(hours * HOUR - 9_000),
  summary: { device: "", results },
});

export const jobs = () => [
  agentJob(1),
  importJob("gcp", 5, 38_912, [ok("gcp", 410), ok("correlate", 88)]),
  importJob("azure", 6, 61_440, [ok("azure", 530), ok("correlate", 91)]),
  importJob("aws", 7, 74_752, [ok("aws", 620), ok("correlate", 90)]),
  agentJob(2),
  importJob("azurehound", 30, 512_000, [ok("azurehound", 1890), ok("correlate", 93)]),
  importJob("ad", 31, 2_936_012, [ok("ad", 7340), ok("correlate", 97)]),
  agentJob(3),
];

// ------------------------------------------------------------------- tools ---

export function tools(): ToolsResponse {
  const installed: Record<string, ToolState> = {};
  for (const t of catalog as CatalogTool[]) {
    if (t.kind === "system") continue;
    const data = t.kind === "data";
    const version = data ? "v6.1.3" : VERSIONS[t.name];
    if (!version) continue; // a new tool shows as not installed
    installed[t.name] = {
      name: t.name,
      status: "ready",
      source: "download",
      version,
      updated: ago(data ? DAY : 9 * DAY),
      files: (data ? ["any"] : ["linux/amd64", "windows/amd64"]).map((platform) => ({
        platform,
        file: data ? "vulnerability.db" : platform.startsWith("windows") ? `${t.name}.exe` : t.name,
        sha256: "0".repeat(64), // no real file behind it
        size: data ? 1_181_116_006 : 58_720_256,
        verified: t.checksum !== "none",
        version,
        built: data ? ago(DAY + 5 * HOUR) : undefined,
      })),
    };
  }
  return { catalog: catalog as CatalogTool[], installed };
}

// ------------------------------------------------------------------ tokens ---

export const tokens = () => [
  { id: "0000000000000001", name: "IDE assistant", role: "viewer", hint: "itp_demo", createdBy: "demo", created: ago(12 * DAY), expires: ago(-78 * DAY), lastUsed: ago(3 * HOUR) },
];

// ------------------------------------------------ integrations, connectors ---

const integration = (v: Pick<IntegrationView, "id"> & Partial<IntegrationView>): IntegrationView => ({
  enabled: true,
  auto: { enabled: false, minSeverity: "Critical", maxPerDay: 20 },
  updated: ago(20 * DAY),
  secrets: {},
  ...v,
});

export const integrations = (): IntegrationsResponse => ({
  secretsAvailable: true,
  smtpConfigured: true,
  integrations: [
    integration({
      id: "jira",
      url: "https://jira.example.com",
      deployment: "cloud",
      email: "itopsy@example.com",
      project: "SEC",
      issueType: "Task",
      labels: ["itopsy"],
      auto: { enabled: true, minSeverity: "Critical", maxPerDay: 20 },
      secrets: { token: true },
    }),
    integration({ id: "report", recipients: ["security@example.com"], frequency: "weekly", weekday: 1, hour: 8, minSeverity: "High" }),
    integration({ id: "aws", useDefaultCredentials: true, regions: "eu-west-1", intervalHours: 24 }),
    integration({ id: "azure", useManagedIdentity: true, intervalHours: 24 }),
    integration({ id: "gcp", useMetadataServer: true, projects: "itopsy-prod-1", intervalHours: 24 }),
    integration({ id: "entra", tenant: "itopsy.onmicrosoft.com", appId: "00000000-0000-0000-0000-000000000000", intervalHours: 168, secrets: { secret: true } }),
  ],
});

const ran = (id: string, hours: number, every: number): ConnectorStatus => ({
  running: false,
  lastRun: ago(hours * HOUR),
  lastJob: `demo-import-${id}`,
  next: ago((hours - every) * HOUR),
});
export const connectors = (): Record<string, ConnectorStatus> => ({
  gcp: ran("gcp", 5, 24),
  azure: ran("azure", 6, 24),
  aws: ran("aws", 7, 24),
  entra: ran("azurehound", 30, 168),
});

// --------------------------------------------------------------- snapshots ---

type SnapFinding = Pick<Finding, "id" | "title" | "severity" | "category" | "affected" | "remediation">;
interface Snapshot {
  id: string;
  taken: string;
  findings: SnapFinding[];
  counts: Record<string, number>;
}

const snapshotId = (taken: string, tail: string) => `${taken.replace(/[-:Z]/g, "")}-${tail}`;

const FIXED: Record<"telnet" | "ftp", SnapFinding> = {
  telnet: {
    id: "svc:23",
    title: "Clear-text remote shells exposed (Telnet / r-services)",
    severity: "High",
    category: "Exposure",
    affected: ["192.168.0.1:23/tcp"],
    remediation: ["Disable telnet / r-services and use SSH with key authentication."],
  },
  ftp: {
    id: "svc:21",
    title: "Unencrypted file transfer (FTP / TFTP)",
    severity: "Medium",
    category: "Exposure",
    affected: ["192.168.0.102:21/tcp"],
    remediation: ["Replace with SFTP / FTPS or HTTPS uploads."],
  },
};

let snapshots: Promise<Snapshot[]> | undefined;
/**
 * Newest first. The latest one holds the findings the demo shows; the older
 * ones are derived from it, so they follow when rules or sample data change.
 */
function history(): Promise<Snapshot[]> {
  return (snapshots ??= (async () => {
    const d = await loadDataset();
    const now: SnapFinding[] = computeFindings(d, "en");
    const counts = inventoryCounts(d.counts);
    const without = (list: SnapFinding[], ...ids: string[]) => list.filter((f) => !ids.includes(f.id));
    /** With n fewer affected objects than now. */
    const fewer = (list: SnapFinding[], id: string, n: number) =>
      list.map((f) => (f.id === id && f.affected.length > n ? { ...f, affected: f.affected.slice(0, -n) } : f));
    const less = (c: Record<string, number>, by: Record<string, number>) =>
      Object.fromEntries(Object.entries(c).map(([k, v]) => [k, Math.max(0, v - (by[k] ?? 0))]));

    const lastWeek = [...fewer(fewer(without(now, "aws:public-buckets", "gcp:external-privileged", "ad:asrep"), "ad:da-count", 2), "ad:stale", 5), FIXED.telnet];
    const before = [...fewer(without(lastWeek, "azure:open-admin-ports", "aws:old-access-keys"), "ad:laps", 3), FIXED.ftp];
    const weekCounts = less(counts, { User: 4, Computer: 1, Group: 2, Package: 17, Service: -1 });
    const snap = (days: number, tail: string, findings: SnapFinding[], c: Record<string, number>): Snapshot => {
      const taken = ago(days * DAY + 2 * HOUR - 60_000);
      return { id: snapshotId(taken, tail), taken, findings, counts: c };
    };
    return [
      snap(0, "d3e0a1", now, counts),
      snap(7, "d3e0a2", lastWeek, weekCounts),
      snap(14, "d3e0a3", before, less(weekCounts, { User: 2, Package: 9, Service: -1 })),
    ];
  })());
}

const meta = (s: Snapshot) => ({ id: s.id, taken: s.taken, count: s.findings.length });
export const snapshotList = async () => (await history()).map(meta);

/** What the hub's DiffFindings and DiffCounts compute (findings.go). */
export async function diff(from: string | null, to: string | null) {
  const list = await history();
  const pick = (id: string | null, fallback: number) =>
    id === "latest" ? list[0] : id === "previous" ? list[1] : (list.find((s) => s.id === id) ?? list[fallback]);
  const a = pick(from, 1);
  const b = pick(to, 0);
  const prev = new Map(a.findings.map((f) => [f.id, f]));
  const ids = new Set(b.findings.map((f) => f.id));
  const same = (x: SnapFinding, y: SnapFinding) => x.severity === y.severity && [...x.affected].sort().join("\0") === [...y.affected].sort().join("\0");
  const common = b.findings.flatMap((after) => {
    const before = prev.get(after.id);
    return before ? [{ before, after }] : [];
  });
  const changed = common.filter((c) => !same(c.before, c.after));
  return {
    from: meta(a),
    to: meta(b),
    new: b.findings.filter((f) => !prev.has(f.id)),
    resolved: a.findings.filter((f) => !ids.has(f.id)),
    changed,
    unchanged: common.length - changed.length,
    inventory: [...new Set([...Object.keys(a.counts), ...Object.keys(b.counts)])]
      .map((label) => ({ label, before: a.counts[label] ?? 0, after: b.counts[label] ?? 0 }))
      .filter((c) => c.before !== c.after)
      .sort((x, y) => Math.abs(y.after - y.before) - Math.abs(x.after - x.before)),
  };
}

// ----------------------------------------------------------------- tickets ---

export async function tickets(): Promise<Ticket[]> {
  const [latest] = await history();
  const ticket = (n: number, findingId: string, days: number, state: Ticket["state"], remoteState: string, fixed?: SnapFinding): Ticket[] => {
    const f = fixed ?? latest.findings.find((x) => x.id === findingId);
    if (!f) return []; // the rule was renamed or removed
    return [
      {
        id: `demo-${n}`,
        provider: "jira",
        findingId,
        title: f.title,
        severity: f.severity,
        key: `SEC-${n}`,
        url: `https://jira.example.com/browse/SEC-${n}`,
        state,
        remoteState,
        closed: state === "closed" || state === "verified",
        auto: f.severity === "Critical",
        createdBy: f.severity === "Critical" ? undefined : "demo",
        created: ago(days * DAY),
        lastSync: ago(HOUR / 4),
      },
    ];
  };
  return [
    ...ticket(131, "aws:root-mfa", 6, "open", "In Progress"),
    ...ticket(128, "ad:dcsync", 13, "open", "To Do"),
    ...ticket(124, "ad:asrep", 15, "regressed", "Reopened"),
    ...ticket(119, "svc:23", 18, "verified", "Done", FIXED.telnet),
  ];
}

// ------------------------------------------------------------------ report ---

export const reportStatus = (): ReportStatus => ({ smtpConfigured: true, lastSent: ago(3 * DAY), next: ago(-4 * DAY) });

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** A short form of the hub's email report (reports.go), which is English only. */
export async function reportHtml(): Promise<string> {
  const d = await diff("previous", "latest");
  const [latest] = await history();
  const color = (s: Severity) => SEVERITY_COLOR[s];
  const line = (f: SnapFinding) => `<li><span style="color:${color(f.severity)}">${f.severity}</span> · ${escapeHtml(f.title)} (${f.affected.length} affected)</li>`;
  const bySeverity = Map.groupBy(latest.findings, (f) => f.severity);
  const top = latest.findings.filter((f) => f.severity === "Critical" || f.severity === "High").slice(0, 25);
  const h2 = 'style="font-size:16px;margin:20px 0 8px"';
  const ul = 'style="margin:0;padding-left:20px;font-size:13px;line-height:1.6"';
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Itopsy security report</title></head>
<body style="margin:0;padding:24px;background:#f4f5f7;font-family:Segoe UI,Helvetica,Arial,sans-serif;color:#1f2937">
<div style="max-width:720px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:24px">
<h1 style="margin:0 0 4px;font-size:20px">Itopsy security report</h1>
<p style="margin:0 0 16px;color:#6b7280;font-size:13px">Sample report of the demo · changes since ${new Date(d.from.taken).toLocaleDateString("en-GB", { dateStyle: "long" })}</p>
<p style="font-size:14px"><b>${latest.findings.length}</b> findings:
${[...bySeverity].map(([s, fs]) => `<span style="display:inline-block;margin:2px;padding:2px 8px;border-radius:4px;background:${color(s)};color:#fff;font-size:12px">${fs.length} ${s}</span>`).join("")}</p>
<h2 ${h2}>New findings</h2><ul ${ul}>${d.new.map(line).join("")}</ul>
<h2 ${h2}>Resolved</h2><ul ${ul}>${d.resolved.map((f) => `<li>${escapeHtml(f.title)}</li>`).join("")}</ul>
<h2 ${h2}>Top findings (High and above)</h2><ul ${ul}>${top.map(line).join("")}</ul>
</div></body></html>`;
}
