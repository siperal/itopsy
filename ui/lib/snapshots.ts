// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Server-side: pushes the computed findings to the hub as snapshots, so the
// hub can track change, verify fixes and drive ticketing without anyone
// signed in. Started once per server process from instrumentation.ts.
import { loadDataset } from "./dataset";
import { computeFindings } from "./findings";
import { hubConfigured, hubFetch } from "./hub";
import { isMock } from "./db";

const POLL_MS = 60_000;
/** Push at least this often, even without new jobs (graph edited by hand). */
const MAX_AGE_MS = 15 * 60_000;

interface HubJob {
  id: string;
  status: string;
  finished?: string;
}

/** Node counts per label, without the labels every node of a kind shares. */
export function inventoryCounts(counts: Record<string, number>): Record<string, number> {
  // OpenGraph imports add a label per kind: keep the largest ones, below the
  // hub's limit of 500 labels per snapshot.
  return Object.fromEntries(
    Object.entries(counts)
      .filter(([k]) => k !== "SPDXElement" && k !== "Base" && k !== "OpenGraph")
      .sort((a, b) => b[1] - a[1])
      .slice(0, 400),
  );
}

/** Computes the findings (in English, so ids and texts are stable) and sends them. */
export async function pushSnapshot(): Promise<void> {
  const d = await loadDataset(true);
  const findings = computeFindings(d, "en").map((f) => ({
    id: f.id,
    title: f.title,
    severity: f.severity,
    category: f.category,
    layer: f.layer,
    summary: f.summary,
    affected: f.affected,
    remediation: f.remediation,
    references: f.references,
  }));
  const res = await hubFetch("/api/v1/findings/snapshot", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ findings, counts: inventoryCounts(d.counts) }),
  });
  if (!res.ok) throw new Error(`hub answered ${res.status}`);
}

/** The newest finished job, as "<id>@<finished>". */
async function latestFinishedJob(): Promise<string | null> {
  const res = await hubFetch("/api/v1/jobs", { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) return null;
  const { jobs } = (await res.json()) as { jobs: HubJob[] };
  const done = jobs.find((j) => j.finished && (j.status === "done" || j.status === "failed"));
  return done ? `${done.id}@${done.finished}` : null;
}

let started = false;

export function startSnapshotLoop(): void {
  if (started || isMock() || !hubConfigured() || process.env.ITOPSY_SNAPSHOTS === "off") return;
  started = true;
  let lastJob: string | null | undefined; // undefined: not pushed yet
  let lastPush = 0;
  let warned = false;

  const tick = async () => {
    try {
      const job = await latestFinishedJob();
      if (lastJob === undefined || job !== lastJob || Date.now() - lastPush > MAX_AGE_MS) {
        await pushSnapshot();
        lastJob = job;
        lastPush = Date.now();
        warned = false;
      }
    } catch (err) {
      // The hub or Memgraph may still be starting: warn once, keep trying.
      if (!warned) console.warn("findings snapshot:", err instanceof Error ? err.message : err);
      warned = true;
    }
  };
  setTimeout(tick, 10_000);
  setInterval(tick, POLL_MS).unref?.();
}
