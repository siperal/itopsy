// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import Container from "@/components/Container";
import HubNotice, { isHubMissing } from "@/components/HubNotice";
import PageEntry from "@/components/PageEntry";
import Sidebar from "@/components/Sidebar";
import StateBlock from "@/components/StateBlock";
import { useI18n } from "@/lib/i18n/client";
import { SEVERITY_COLOR, type Severity } from "@/lib/nodes/vuln";
import { useFetch } from "@/lib/useFetch";
import { ArrowPathIcon, ClockIcon } from "@heroicons/react/24/outline";
import { useState } from "react";

interface Meta {
  id: string;
  taken: string;
  count: number;
}
interface DiffFinding {
  id: string;
  title: string;
  severity: Severity;
  affected: string[];
}
interface ChangesResponse {
  snapshots: Meta[];
  diff: {
    from: Meta | null;
    to: Meta | null;
    new: DiffFinding[];
    resolved: DiffFinding[];
    changed: { before: DiffFinding; after: DiffFinding }[];
    unchanged: number;
    inventory: { label: string; before: number; after: number }[];
  };
}

function FindingList({ title, items, tone, render }: { title: string; items: DiffFinding[]; tone: string; render?: (f: DiffFinding) => React.ReactNode }) {
  const { t: all } = useI18n();
  if (!items.length) return null;
  return (
    <section className="flex flex-col gap-2">
      <h2 className={`text-sm font-semibold tracking-wide uppercase ${tone}`}>
        {title} · {items.length}
      </h2>
      <ul className="flex flex-col divide-y divide-mist-100 rounded-lg border border-mist-200 bg-white">
        {items.map((f) => (
          <li key={f.id} className="flex items-start gap-3 px-4 py-2 text-sm">
            <span className="mt-0.5 inline-block w-16 shrink-0 rounded px-1 text-center text-xs font-medium text-white" style={{ backgroundColor: SEVERITY_COLOR[f.severity] }}>
              {all.severity[f.severity] ?? f.severity}
            </span>
            <a href={`/mitigations#${encodeURIComponent(f.id)}`} className="min-w-0 flex-1 text-mist-800 hover:underline">
              {f.title}
            </a>
            <span className="shrink-0 text-xs text-mist-500">{render ? render(f) : all.changes.affected(f.affected?.length ?? 0)}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

export default function ChangesView() {
  const { t: all, dateTime, num } = useI18n();
  const t = all.changes;
  const [from, setFrom] = useState("previous");
  const [to, setTo] = useState("latest");
  const res = useFetch<ChangesResponse>(`/api/changes?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
  const d = res.data?.diff;
  const snaps = res.data?.snapshots ?? [];
  const label = (m: Meta) => t.snapshot(dateTime(m.taken), m.count);
  const changedBefore = new Map((d?.changed ?? []).map((c) => [c.after.id, c.before]));
  const empty = d && !d.new.length && !d.resolved.length && !d.changed.length && !d.inventory.length;

  const picker = (value: string, set: (v: string) => void, special: [string, string]) => (
    <select value={value} onChange={(e) => set(e.target.value)} className="max-w-72 rounded-md border border-mist-300 bg-white px-2 py-1 text-sm text-mist-700">
      <option value={special[0]}>{special[1]}</option>
      {snaps.map((m) => (
        <option key={m.id} value={m.id}>
          {label(m)}
        </option>
      ))}
    </select>
  );

  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry
          title={t.title}
          icon={ClockIcon}
          subtitle={t.subtitle}
          actions={
            <button onClick={res.reload} className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100">
              <ArrowPathIcon className={`size-4 ${res.loading ? "animate-spin" : ""}`} /> {all.common.refresh}
            </button>
          }
        >
          {snaps.length > 1 && (
            <div className="flex flex-wrap items-center gap-2 text-sm text-mist-600">
              {t.from} {picker(from, setFrom, ["previous", t.previous])} {t.to} {picker(to, setTo, ["latest", t.latest])}
            </div>
          )}
        </PageEntry>

        <div className="flex max-w-5xl flex-col gap-5 p-6">
          {isHubMissing(res.failure) ? (
            <HubNotice failure={res.failure} onRetry={res.reload} text={t.needHub} />
          ) : !res.data ? (
            <StateBlock loading={res.loading} error={res.error} />
          ) : snaps.length === 0 ? (
            <StateBlock empty={t.noSnapshots} />
          ) : snaps.length === 1 ? (
            <StateBlock empty={t.onlyOne} />
          ) : (
            <>
              {d?.from && d.to && (
                <p className="text-sm text-mist-600">
                  {label(d.from)} → {label(d.to)}
                  {d.unchanged > 0 && <span className="text-mist-400"> · {t.unchanged(d.unchanged)}</span>}
                </p>
              )}
              {empty && <StateBlock empty={t.none} />}
              <FindingList title={t.newFindings} items={d?.new ?? []} tone="text-red-700" />
              <FindingList title={t.resolved} items={d?.resolved ?? []} tone="text-green-700" />
              <FindingList
                title={t.changed}
                items={(d?.changed ?? []).map((c) => c.after)}
                tone="text-amber-700"
                render={(f) => {
                  const b = changedBefore.get(f.id);
                  return `${t.affected(f.affected?.length ?? 0)} · ${t.was(b ? (all.severity[b.severity] ?? b.severity) : "?", b?.affected?.length ?? 0)}`;
                }}
              />
              {d && d.inventory.length > 0 && (
                <section className="flex flex-col gap-2">
                  <h2 className="text-sm font-semibold tracking-wide text-mist-600 uppercase">{t.inventory}</h2>
                  <table className="max-w-md rounded-lg border border-mist-200 bg-white text-sm">
                    <thead className="text-xs text-mist-500">
                      <tr>
                        <th className="px-3 py-1.5 text-left font-medium">{t.type}</th>
                        <th className="px-3 py-1.5 text-right font-medium">{t.before}</th>
                        <th className="px-3 py-1.5 text-right font-medium">{t.after}</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody className="text-mist-700">
                      {d.inventory.map((c) => {
                        const delta = c.after - c.before;
                        return (
                          <tr key={c.label} className="border-t border-mist-100">
                            <td className="px-3 py-1">{c.label}</td>
                            <td className="px-3 py-1 text-right">{num(c.before)}</td>
                            <td className="px-3 py-1 text-right">{num(c.after)}</td>
                            <td className={`px-3 py-1 text-right text-xs ${delta > 0 ? "text-red-700" : "text-green-700"}`}>
                              {delta > 0 ? "+" : ""}
                              {num(delta)}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </section>
              )}
            </>
          )}
        </div>
      </Container>
    </>
  );
}
