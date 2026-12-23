// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import Container from "@/components/Container";
import PageEntry from "@/components/PageEntry";
import Sidebar from "@/components/Sidebar";
import StateBlock from "@/components/StateBlock";
import { useI18n } from "@/lib/i18n/client";
import type { Insights } from "@/lib/insights";
import { SEVERITY_COLOR, Severity } from "@/lib/nodes/vuln";
import { useFetch } from "@/lib/useFetch";
import { ArrowPathIcon, ChartPieIcon, SparklesIcon } from "@heroicons/react/24/outline";
import Link from "next/link";
import { ReactNode } from "react";

const SEVS: Severity[] = ["Critical", "High", "Medium", "Low"];

function Tile({ label, value, href, hint }: { label: string; value: number | string; href?: string; hint?: string }) {
  const { num } = useI18n();
  const body = (
    <div className="flex h-full flex-col justify-between rounded-lg border border-mist-200 bg-white p-4 shadow-sm transition hover:border-mist-300" title={hint}>
      <div className="text-xs font-medium tracking-wide text-mist-500 uppercase">{label}</div>
      <div className="font-display mt-2 text-3xl font-semibold text-mist-800 tabular-nums">
        {typeof value === "number" ? num(value) : value}
      </div>
    </div>
  );
  return href ? <Link href={href}>{body}</Link> : body;
}

function Card({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <section className="flex flex-col rounded-lg border border-mist-200 bg-white p-4 shadow-sm">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold text-mist-700">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}

/** Single-series horizontal bars; label + value as text, bar = magnitude. */
function Bars({
  rows,
  empty,
}: {
  rows: { label: ReactNode; value: number; color?: string; tip: string }[];
  empty: ReactNode;
}) {
  const { num } = useI18n();
  const max = Math.max(1, ...rows.map((r) => r.value));
  if (!rows.length || rows.every((r) => r.value === 0)) return <p className="text-sm text-mist-500">{empty}</p>;
  return (
    <ul className="flex flex-col gap-2">
      {rows.map((r, i) => (
        <li key={i} className="group grid grid-cols-[minmax(0,10rem)_1fr_3rem] items-center gap-3 text-sm" title={r.tip}>
          <span className="truncate text-mist-700">{r.label}</span>
          <span className="h-3 rounded-r bg-mist-100">
            <span
              className="block h-3 rounded-r transition-opacity group-hover:opacity-80"
              style={{ width: `${Math.max(2, (100 * r.value) / max)}%`, backgroundColor: r.color ?? "#4a5872" }}
            />
          </span>
          <span className="text-right text-mist-800 tabular-nums">{num(r.value)}</span>
        </li>
      ))}
    </ul>
  );
}

function SevChip({ s }: { s: Severity }) {
  const { t } = useI18n();
  return (
    <span className="inline-block w-16 shrink-0 rounded px-1 text-center text-xs font-medium text-white" style={{ backgroundColor: SEVERITY_COLOR[s] }}>
      {t.severity[s]}
    </span>
  );
}

export default function InsightsView() {
  const { data, loading, error, reload } = useFetch<Insights>("/api/insights");
  const { askAi } = useItopsyData();
  const { t: all, dateTime } = useI18n();
  const t = all.insights;
  const c = data?.counts ?? {};

  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry
          title={t.title}
          icon={ChartPieIcon}
          subtitle={data ? t.subtitle(dateTime(data.generatedAt)) : undefined}
          actions={
            <>
              <button
                onClick={() => askAi(t.briefQuestion)}
                className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100"
              >
                <SparklesIcon className="size-4" /> {t.briefMe}
              </button>
              <button
                onClick={reload}
                className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100"
              >
                <ArrowPathIcon className={`size-4 ${loading ? "animate-spin" : ""}`} /> {all.common.refresh}
              </button>
            </>
          }
        />

        {!data && <StateBlock loading={loading} error={error} onRetry={reload} />}

        {data && (
          <div className="flex flex-col gap-4 p-6">
            {data.warnings.length > 0 && (
              <div className="rounded-md border border-amber-200 bg-amber-50 px-4 py-2 text-sm text-amber-800">
                {data.warnings.map((w) => (
                  <div key={w}>{w}</div>
                ))}
              </div>
            )}

            <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
              <Tile label={t.devices} value={c.Device ?? 0} href="/agents" />
              <Tile label={t.hosts} value={c.Host ?? 0} href="/infra" />
              <Tile label={t.services} value={c.Service ?? 0} href="/infra" />
              <Tile label={t.components} value={c.Component ?? 0} href="/apps" />
              <Tile label={all.common.vulnerabilities} value={c.Vulnerability ?? 0} href="/apps" hint={t.vulnsTip} />
              <Tile label={t.users} value={data.identity.users} href="/identity" />
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              <Card
                title={t.findingsBySeverity}
                action={
                  <Link href="/mitigations" className="shrink-0 text-xs whitespace-nowrap text-cta hover:underline">
                    {t.planLink}
                  </Link>
                }
              >
                <Bars
                  empty={t.noFindings}
                  rows={SEVS.map((s) => ({
                    label: all.severity[s],
                    value: data.findingsBySeverity[s] ?? 0,
                    color: SEVERITY_COLOR[s],
                    tip: t.findingsTip(data.findingsBySeverity[s] ?? 0, s),
                  }))}
                />
              </Card>
              <Card title={t.vulnsBySeverity}>
                <Bars
                  empty={t.noVulnData}
                  rows={SEVS.map((s) => ({
                    label: all.severity[s],
                    value: data.vulnSeverity[s] ?? 0,
                    color: SEVERITY_COLOR[s],
                    tip: t.advisoriesTip(data.vulnSeverity[s] ?? 0, s),
                  }))}
                />
                {data.kevCount > 0 && (
                  <p className="mt-3 text-sm font-medium text-red-700">{t.kev(data.kevCount)}</p>
                )}
              </Card>
              <Card title={t.identityExposure}>
                <Bars
                  empty={t.noAd}
                  rows={[
                    { label: t.domainAdmins, value: data.identity.domainAdmins, tip: t.domainAdminsTip },
                    { label: t.kerberoastable, value: data.identity.kerberoastable, tip: t.kerberoastableTip },
                    { label: t.asrep, value: data.identity.asrep, tip: t.asrepTip },
                    { label: t.dcsync, value: data.identity.dcsync, tip: t.dcsyncTip },
                    { label: t.daSessions, value: data.identity.daSessions, tip: t.daSessionsTip },
                  ]}
                />
              </Card>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Card title={t.topRisks}>
                {data.topFindings.length === 0 ? (
                  <p className="text-sm text-mist-500">{t.nothing}</p>
                ) : (
                  <ul className="flex flex-col divide-y divide-mist-100">
                    {data.topFindings.map((f) => (
                      <li key={f.id} className="flex items-start gap-3 py-2">
                        <SevChip s={f.severity} />
                        <div className="min-w-0 flex-1">
                          <Link href={`/mitigations#${encodeURIComponent(f.id)}`} className="text-sm font-medium text-mist-800 hover:underline">
                            {f.title}
                          </Link>
                          <p className="line-clamp-2 text-xs text-mist-500">{f.summary}</p>
                        </div>
                        <Link href={f.layer} className="shrink-0 text-xs text-cta hover:underline">
                          {t.view}
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
              <Card title={t.topPackages}>
                {data.topPackages.length === 0 ? (
                  <p className="text-sm text-mist-500">{t.noPackages}</p>
                ) : (
                  <ul className="flex flex-col divide-y divide-mist-100">
                    {data.topPackages.map((p) => (
                      <li key={`${p.component}@${p.version}`} className="flex items-center gap-3 py-1.5 text-sm">
                        <SevChip s={p.severity} />
                        <span className="min-w-0 flex-1 truncate text-mist-800" title={p.component}>
                          {p.component}
                        </span>
                        <span className="font-mono text-xs text-mist-500">{p.version}</span>
                        <span className="min-w-14 text-right whitespace-nowrap text-mist-700 tabular-nums">{t.vulnCount(p.vulns)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <Card title={t.topPorts}>
                <Bars
                  empty={t.noScans}
                  rows={data.topPorts.map((p) => ({
                    label: (
                      <>
                        <span className="font-mono">{p.port}</span> <span className="text-mist-500">{p.name}</span>
                      </>
                    ),
                    value: p.hosts,
                    tip: t.portTip(p.hosts, `${p.port}/${p.name}`),
                  }))}
                />
              </Card>
              <Card title={t.licenses}>
                <Bars
                  empty={t.noSpdx}
                  rows={data.licenses.map((l) => ({ label: l.license, value: l.packages, tip: t.licenseTip(l.packages, l.license) }))}
                />
              </Card>
            </div>
          </div>
        )}
      </Container>
    </>
  );
}
