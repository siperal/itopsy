// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import Container from "@/components/Container";
import PageEntry from "@/components/PageEntry";
import Sidebar from "@/components/Sidebar";
import StateBlock from "@/components/StateBlock";
import { type Finding, type FindingCategory, LOW_VULNS_ID } from "@/lib/findings";
import { useI18n } from "@/lib/i18n/client";
import type { Messages } from "@/lib/i18n";
import { fold } from "@/lib/i18n/lang";
import { SEVERITY_COLOR, Severity } from "@/lib/nodes/vuln";
import { useFetch } from "@/lib/useFetch";
import { isAdmin, useMe } from "@/lib/useMe";
import type { Ticket, TicketsResponse } from "@/lib/tickets";
import TicketBadge from "@/components/TicketBadge";
import {
  ArrowPathIcon,
  ChevronDownIcon,
  ClipboardDocumentIcon,
  MagnifyingGlassIcon,
  ShieldCheckIcon,
  SparklesIcon,
  TicketIcon,
} from "@heroicons/react/24/outline";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";

interface MitigationsResponse {
  source: string;
  generatedAt: string;
  findings: Finding[];
  warnings: string[];
}

const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];
const CATS: FindingCategory[] = ["Attack path", "Vulnerability", "Exposure", "Identity", "License", "Hygiene", "AI", "Cloud"];

function Toggle({
  on,
  onClick,
  children,
  color,
  empty,
}: {
  on: boolean;
  onClick: () => void;
  children: React.ReactNode;
  color?: string;
  /** Nothing to filter: shown, but not clickable. */
  empty?: boolean;
}) {
  const { t } = useI18n();
  return (
    <button
      onClick={onClick}
      aria-pressed={on}
      disabled={empty}
      title={empty ? t.mitigations.emptyGroup : undefined}
      className={`flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium transition ${
        empty
          ? "cursor-default border-dashed border-mist-200 text-mist-400"
          : on
            ? "border-mist-400 bg-white text-mist-800 shadow-sm"
            : "border-mist-200 bg-mist-100 text-mist-400 line-through"
      }`}
    >
      {color && <span className="size-2.5 rounded-full" style={{ backgroundColor: color, opacity: on ? 1 : 0.4 }} />}
      {children}
    </button>
  );
}

function asMarkdown(f: Finding, { severity, mitigations: t }: Messages): string {
  return [
    `## [${severity[f.severity]}] ${f.title}`,
    "",
    f.summary,
    "",
    `**${t.affected}:** ` + f.affected.join(", "),
    "",
    `**${t.remediation}:**`,
    ...f.remediation.map((r, i) => `${i + 1}. ${r}`),
    ...(f.references?.length ? ["", `**${t.references}:**`, ...f.references.map((r) => `- ${r}`)] : []),
  ].join("\n");
}

interface TicketProps {
  tickets: Ticket[];
  /** Trackers where an admin can still create a ticket for this finding. */
  canCreate: string[];
  onCreated: () => void;
}

function TicketActions({ f, canCreate, onCreated }: { f: Finding } & Omit<TicketProps, "tickets">) {
  const t = useI18n().t.ticketing;
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<string>();
  const create = async (provider: string) => {
    setBusy(provider);
    setError(undefined);
    try {
      const r = await fetch("/api/tickets", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ findingId: f.id, provider }) });
      const body = await r.json().catch(() => ({}));
      if (!r.ok && r.status !== 409) throw new Error(body.error ?? `${r.status}`);
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy("");
    }
  };
  return (
    <>
      {canCreate.map((p) => (
        <button
          key={p}
          disabled={busy !== ""}
          onClick={() => create(p)}
          className="flex items-center gap-1 rounded-md border border-mist-200 px-2 py-1 text-xs text-mist-700 hover:bg-mist-100 disabled:opacity-50"
        >
          <TicketIcon className="size-3.5" /> {busy === p ? t.creating : t.create(t.trackers[p] ?? p)}
        </button>
      ))}
      {error && <span className="w-full text-xs text-red-700">{error}</span>}
    </>
  );
}

function FindingCard({ f, open, linked, onToggle, tickets, canCreate, onCreated }: { f: Finding; open: boolean; linked: boolean; onToggle: () => void } & TicketProps) {
  const { askAi } = useItopsyData();
  const { t: all } = useI18n();
  const t = all.mitigations;
  const [copied, setCopied] = useState(false);
  const shown = open ? f.affected : f.affected.slice(0, 6);
  return (
    <article id={f.id} className={`scroll-mt-4 rounded-lg border border-mist-200 bg-white shadow-sm ${linked ? "ring-2 ring-cta/50" : ""}`}>
      <button onClick={onToggle} className="flex w-full items-start gap-3 px-4 py-3 text-left" aria-expanded={open}>
        <span
          className="mt-0.5 inline-block w-16 shrink-0 rounded px-1 text-center text-xs font-medium text-white"
          style={{ backgroundColor: SEVERITY_COLOR[f.severity] }}
        >
          {all.severity[f.severity]}
        </span>
        <div className="min-w-0 flex-1">
          <h3 className="text-sm font-semibold text-mist-800">{f.title}</h3>
          <p className="text-sm text-mist-600">{f.summary}</p>
        </div>
        <span className="shrink-0 rounded bg-mist-100 px-1.5 py-0.5 text-xs text-mist-600">{all.category[f.category]}</span>
        <ChevronDownIcon className={`size-4 shrink-0 text-mist-500 transition-transform ${open ? "rotate-180" : ""}`} />
      </button>

      <div className="border-t border-mist-100 px-4 py-2">
        <div className="flex flex-wrap gap-1">
          {shown.map((a) => (
            <span key={a} className="rounded bg-mist-100 px-1.5 py-0.5 font-mono text-xs text-mist-700">
              {a}
            </span>
          ))}
          {!open && f.affected.length > shown.length && (
            <button onClick={onToggle} className="text-xs text-cta hover:underline">
              {all.common.more(f.affected.length - shown.length)}
            </button>
          )}
        </div>
        {tickets.length > 0 && (
          <div className="mt-1.5 flex flex-wrap gap-3">
            {tickets.map((tk) => (
              <TicketBadge key={tk.id} ticket={tk} />
            ))}
          </div>
        )}
      </div>

      {open && (
        <div className="grid gap-4 border-t border-mist-100 px-4 py-3 md:grid-cols-[2fr_1fr]">
          <div>
            <h4 className="mb-1 text-xs font-semibold tracking-wide text-mist-500 uppercase">{t.remediation}</h4>
            <ol className="list-decimal space-y-1 pl-5 text-sm text-mist-800">
              {f.remediation.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ol>
            {f.evidence && f.evidence.length > 0 && (
              <>
                <h4 className="mt-3 mb-1 text-xs font-semibold tracking-wide text-mist-500 uppercase">{t.evidence}</h4>
                <ul className="space-y-0.5 font-mono text-xs text-mist-600">
                  {f.evidence.slice(0, 30).map((e) => (
                    <li key={e} className="break-all">
                      {e}
                    </li>
                  ))}
                  {f.evidence.length > 30 && <li>{t.moreEvidence(f.evidence.length - 30)}</li>}
                </ul>
              </>
            )}
          </div>
          <div className="flex flex-col gap-2">
            {f.references && f.references.length > 0 && (
              <div>
                <h4 className="mb-1 text-xs font-semibold tracking-wide text-mist-500 uppercase">{t.references}</h4>
                <ul className="space-y-0.5 text-xs">
                  {f.references.slice(0, 8).map((r) => (
                    <li key={r} className="truncate">
                      {/^https?:\/\//.test(r) ? (
                        <a href={r} target="_blank" rel="noreferrer noopener" className="text-cta hover:underline">
                          {r}
                        </a>
                      ) : (
                        <span className="text-mist-700">{r}</span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="mt-auto flex flex-wrap gap-2">
              <Link href={f.layer} className="rounded-md border border-mist-200 px-2 py-1 text-xs text-mist-700 hover:bg-mist-100">
                {t.layers[f.layer]}
              </Link>
              <button
                onClick={() => askAi(t.askPlan(f.title, f.summary, f.affected.slice(0, 20).join(", ")))}
                className="flex items-center gap-1 rounded-md border border-mist-200 px-2 py-1 text-xs text-mist-700 hover:bg-mist-100"
              >
                <SparklesIcon className="size-3.5" /> {all.common.askAi}
              </button>
              <button
                onClick={() => {
                  navigator.clipboard.writeText(asMarkdown(f, all)).then(() => {
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1500);
                  });
                }}
                className="flex items-center gap-1 rounded-md border border-mist-200 px-2 py-1 text-xs text-mist-700 hover:bg-mist-100"
              >
                <ClipboardDocumentIcon className="size-3.5" /> {copied ? t.copied : t.copy}
              </button>
              <TicketActions f={f} canCreate={canCreate} onCreated={onCreated} />
            </div>
          </div>
        </div>
      )}
    </article>
  );
}

export default function MitigationsView() {
  const { t: all, dateTime } = useI18n();
  const t = all.mitigations;
  const [refresh, setRefresh] = useState(0);
  const { data, loading, error } = useFetch<MitigationsResponse>(refresh ? `/api/mitigations?refresh=${refresh}` : "/api/mitigations");
  const [sevs, setSevs] = useState<Set<Severity>>(new Set(SEVS));
  const [cats, setCats] = useState<Set<FindingCategory>>(new Set(CATS));
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [linked, setLinked] = useState<string | null>(null);
  // Tickets are optional: without a hub or trackers, the page works as before.
  const tickets = useFetch<TicketsResponse>("/api/tickets");
  const admin = isAdmin(useMe());
  const ticketsOf = useMemo(() => {
    const m = new Map<string, Ticket[]>();
    for (const tk of tickets.data?.tickets ?? []) m.set(tk.findingId, [...(m.get(tk.findingId) ?? []), tk]);
    return m;
  }, [tickets.data]);

  // Deep link (#finding-id) from Insights and Applications: expand it and scroll into view.
  useEffect(() => {
    if (!data) return;
    let id = decodeURIComponent(window.location.hash.slice(1));
    if (!id) return;
    // Low-severity packages have no finding of their own, only the shared one.
    if (id.startsWith("vuln:") && !data.findings.some((f) => f.id === id)) id = LOW_VULNS_ID;
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setOpen((s) => new Set(s).add(id));
    setLinked(id);
    requestAnimationFrame(() => document.getElementById(id)?.scrollIntoView({ block: "start" }));
  }, [data]);

  const findings = useMemo(() => data?.findings ?? [], [data]);
  const visible = useMemo(() => {
    const needle = fold(q.trim());
    return findings.filter(
      (f) =>
        (sevs.has(f.severity) || !SEVS.includes(f.severity)) &&
        cats.has(f.category) &&
        (!needle || fold(`${f.title} ${f.summary} ${f.affected.join(" ")}`).includes(needle)),
    );
  }, [findings, sevs, cats, q]);

  const countBy = <K extends string>(key: (f: Finding) => K) => {
    const m = new Map<K, number>();
    for (const f of findings) m.set(key(f), (m.get(key(f)) ?? 0) + 1);
    return m;
  };
  const bySev = countBy((f) => f.severity);
  const byCat = countBy((f) => f.category);

  const toggle = <T,>(set: Set<T>, v: T) => {
    const n = new Set(set);
    if (n.has(v)) n.delete(v);
    else n.add(v);
    return n;
  };

  const exportAll = () => {
    const md = `# ${t.exportTitle}\n\n${t.exportDate(new Date().toISOString())}\n\n` + visible.map((f) => asMarkdown(f, all)).join("\n\n");
    const url = URL.createObjectURL(new Blob([md], { type: "text/markdown" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = t.exportFile;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry
          title={t.title}
          icon={ShieldCheckIcon}
          subtitle={data ? t.subtitle(findings.length, dateTime(data.generatedAt)) : t.subtitleEmpty}
          actions={
            <>
              <button
                onClick={exportAll}
                disabled={!visible.length}
                className="rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100 disabled:opacity-50"
              >
                {t.export}
              </button>
              <button
                onClick={() => setRefresh(Date.now())}
                className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100"
              >
                <ArrowPathIcon className={`size-4 ${loading ? "animate-spin" : ""}`} /> {all.common.refresh}
              </button>
            </>
          }
        >
          {data && (
            <div className="flex flex-wrap items-center gap-2">
              {SEVS.map((s) => (
                <Toggle key={s} on={sevs.has(s)} onClick={() => setSevs(toggle(sevs, s))} color={SEVERITY_COLOR[s]} empty={!bySev.get(s)}>
                  {all.severity[s]} <span className="tabular-nums">{bySev.get(s) ?? 0}</span>
                </Toggle>
              ))}
              <span className="mx-1 h-4 w-px bg-mist-300" />
              {CATS.map((c) => (
                <Toggle key={c} on={cats.has(c)} onClick={() => setCats(toggle(cats, c))} empty={!byCat.get(c)}>
                  {all.category[c]} <span className="tabular-nums">{byCat.get(c) ?? 0}</span>
                </Toggle>
              ))}
              <label className="ml-auto flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2 py-1">
                <MagnifyingGlassIcon className="size-4 text-mist-400" />
                <input
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  placeholder={t.filter}
                  className="w-56 text-sm outline-none"
                />
              </label>
            </div>
          )}
        </PageEntry>

        {!data && <StateBlock loading={loading} error={error} />}

        {data && (
          <div className="flex flex-col gap-3 p-6">
            {data.warnings.length > 0 && (
              <div className="rounded-md border border-amber-200 bg-amber-50 px-4 py-2 text-sm text-amber-800">
                {data.warnings.map((w) => (
                  <div key={w}>{w}</div>
                ))}
              </div>
            )}
            {findings.length === 0 && (
              <StateBlock empty={t.none} />
            )}
            {findings.length > 0 && visible.length === 0 && <p className="text-sm text-mist-500">{t.noMatch}</p>}
            {visible.map((f) => (
              <FindingCard
                key={f.id}
                f={f}
                open={open.has(f.id)}
                linked={linked === f.id}
                onToggle={() => setOpen(toggle(open, f.id))}
                tickets={ticketsOf.get(f.id) ?? []}
                canCreate={admin ? (tickets.data?.trackers ?? []).filter((p) => !ticketsOf.get(f.id)?.some((tk) => tk.provider === p)) : []}
                onCreated={tickets.reload}
              />
            ))}
          </div>
        )}
      </Container>
    </>
  );
}
