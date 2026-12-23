// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import Container from "@/components/Container";
import PageEntry from "@/components/PageEntry";
import Sidebar from "@/components/Sidebar";
import HubNotice, { isHubMissing } from "@/components/HubNotice";
import StateBlock from "@/components/StateBlock";
import { rich, useI18n } from "@/lib/i18n/client";
import { failureText } from "@/lib/utils";
import { useFetch } from "@/lib/useFetch";
import { isAdmin, useMe } from "@/lib/useMe";
import {
  ArrowPathIcon,
  ArrowUpTrayIcon,
  CloudArrowUpIcon,
} from "@heroicons/react/24/outline";
import Link from "next/link";
import { FormEvent, ReactNode, useEffect, useRef, useState } from "react";

interface Agent {
  device: string;
  remote: string;
  agentVersion: string;
  firstSeen: string;
  lastSeen: string;
  lastJob: string;
  lastStatus: string;
  uploads: number;
  tools?: Record<string, string>;
}

interface SourceResult {
  source: string;
  status: "ok" | "skipped" | "error";
  detail?: string;
  durationMs: number;
}

interface Job {
  id: string;
  kind: "agent" | "import";
  source?: string;
  device?: string;
  remote?: string;
  agentVersion?: string;
  status: "queued" | "running" | "done" | "failed";
  error?: string;
  bytes: number;
  created: string;
  finished?: string;
  summary?: { device: string; results: SourceResult[] };
}

/** `device`: the import belongs to a device, which the user names. */
const IMPORT_TYPES = [
  { value: "nmap", device: false },
  { value: "cyclonedx", device: true },
  { value: "spdx", device: true },
  { value: "grype", device: true },
  { value: "vex", device: false },
  { value: "ad", device: false },
  { value: "azurehound", device: false },
  { value: "aws", device: false },
  { value: "azure", device: false },
  { value: "gcp", device: false },
  { value: "opengraph", device: false },
  { value: "bundle", device: false },
] as const;

type I18n = ReturnType<typeof useI18n>;

const ago = ({ t }: I18n, iso?: string) => {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return t.agents.justNow;
  if (s < 3600) return t.agents.minAgo(Math.floor(s / 60));
  if (s < 86400) return t.agents.hoursAgo(Math.floor(s / 3600));
  return t.agents.daysAgo(Math.floor(s / 86400));
};
const bytes = ({ dec }: I18n, n: number) =>
  n < 1024
    ? `${n} B`
    : n < 1 << 20
      ? `${dec(n / 1024, 1)} KB`
      : `${dec(n / (1 << 20), 1)} MB`;

const STATUS_STYLE: Record<string, string> = {
  done: "bg-green-100 text-green-800",
  ok: "bg-green-100 text-green-800",
  running: "bg-blue-100 text-blue-800",
  queued: "bg-mist-100 text-mist-700",
  skipped: "bg-mist-100 text-mist-600",
  failed: "bg-red-100 text-red-800",
  error: "bg-red-100 text-red-800",
};
function Status({ s, title }: { s: string; title?: string }) {
  const { t } = useI18n();
  return (
    <span
      title={title}
      className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${STATUS_STYLE[s] ?? "bg-mist-100 text-mist-700"}`}
    >
      {t.status[s] ?? s}
    </span>
  );
}

function Card({
  title,
  children,
  action,
}: {
  title: string;
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <section className="rounded-lg border border-mist-200 bg-white p-4 shadow-sm">
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-mist-700">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}

function Code({ children }: { children: string }) {
  return (
    <pre className="overflow-x-auto rounded-md bg-mist-800 px-3 py-2 font-mono text-xs leading-relaxed text-mist-50">
      {children}
    </pre>
  );
}

function ImportForm({
  onDone,
  disabled,
}: {
  onDone: () => void;
  disabled?: boolean;
}) {
  const [type, setType] = useState("nmap");
  const [device, setDevice] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const { t: all } = useI18n();
  const t = all.agents;
  const chosen = IMPORT_TYPES.find((x) => x.value === type)!;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setMsg(null);
    try {
      const q = new URLSearchParams({ type });
      if (device.trim()) q.set("device", device.trim());
      const res = await fetch(`/api/hub/import?${q}`, {
        method: "POST",
        body: file,
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok)
        throw new Error(body.error ?? `${res.status} ${res.statusText}`);
      setMsg({ ok: true, text: t.queued(body.id ?? "") });
      setFile(null);
      onDone();
    } catch (err) {
      setMsg({ ok: false, text: failureText(err, all) });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-3 text-sm">
      <label className="flex flex-col gap-1">
        <span className="text-xs font-medium text-mist-600">{t.type}</span>
        <select
          value={type}
          onChange={(e) => setType(e.target.value)}
          className="rounded-md border border-mist-200 bg-white px-2 py-1.5"
        >
          {IMPORT_TYPES.map((x) => (
            <option key={x.value} value={x.value}>
              {t.importTypes[x.value].label}
            </option>
          ))}
        </select>
        <span className="text-xs text-mist-500">
          {t.importTypes[chosen.value].hint}
        </span>
      </label>
      {chosen.device && (
        <label className="flex flex-col gap-1">
          <span className="text-xs font-medium text-mist-600">
            {t.deviceLabel}
          </span>
          <input
            value={device}
            onChange={(e) => setDevice(e.target.value)}
            required
            placeholder="web-01"
            className="rounded-md border border-mist-200 px-2 py-1.5"
          />
        </label>
      )}
      <label className="flex flex-col gap-1">
        <span className="text-xs font-medium text-mist-600">{t.file}</span>
        <input
          type="file"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="text-sm file:mr-3 file:rounded-md file:border-0 file:bg-mist-100 file:px-3 file:py-1.5 file:text-mist-700"
        />
      </label>
      <button
        type="submit"
        disabled={!file || busy || disabled}
        className="flex items-center justify-center gap-2 rounded-md bg-cta px-3 py-1.5 font-medium text-white hover:bg-cta-hover disabled:opacity-50"
      >
        <ArrowUpTrayIcon className="size-4" /> {busy ? t.uploading : t.import}
      </button>
      {msg && (
        <p className={msg.ok ? "text-green-700" : "text-red-700"}>{msg.text}</p>
      )}
    </form>
  );
}

export default function AgentsView() {
  const { status } = useItopsyData();
  const i18n = useI18n();
  const { t: all, dateTime, dec } = i18n;
  const t = all.agents;
  const admin = isAdmin(useMe());
  const agentsRes = useFetch<{ agents: Agent[] }>("/api/hub/agents");
  const jobsRes = useFetch<{ jobs: Job[] }>("/api/hub/jobs");
  const agents = {
    ...agentsRes,
    data: agentsRes.data ? (agentsRes.data.agents ?? []) : null,
  };
  const jobs = {
    ...jobsRes,
    data: jobsRes.data
      ? [...(jobsRes.data.jobs ?? [])].sort(
          (a, b) => Date.parse(b.created) - Date.parse(a.created),
        )
      : null,
  };
  const reloadAll = () => {
    agents.reload();
    jobs.reload();
  };

  // Poll while something is in flight.
  const busy = (jobs.data ?? []).some(
    (j) => j.status === "queued" || j.status === "running",
  );
  const reloadJobs = useRef(jobs.reload);
  reloadJobs.current = jobs.reload;
  useEffect(() => {
    if (!busy) return;
    const t = setInterval(() => reloadJobs.current(), 3000);
    return () => clearInterval(t);
  }, [busy]);

  const hubDown = agents.error && !agents.data;
  const hubMissing = isHubMissing(agents.failure);
  // The hub usually runs next to the UI; fill in this host once in the browser
  // (rendering it on the server would not match and break hydration).
  const [origin, setOrigin] = useState("hub-host");
  useEffect(() => setOrigin(window.location.hostname), []);

  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry
          title={t.title}
          icon={CloudArrowUpIcon}
          subtitle={t.subtitle}
          actions={
            <button
              onClick={reloadAll}
              className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100"
            >
              <ArrowPathIcon
                className={`size-4 ${agents.loading || jobs.loading ? "animate-spin" : ""}`}
              />{" "}
              {all.common.refresh}
            </button>
          }
        />

        <div className="grid grid-cols-1 gap-4 p-6 xl:grid-cols-[2fr_1fr]">
          <div className="flex min-w-0 flex-col gap-4">
            <Card
              title={`${t.agents}${agents.data ? ` (${agents.data.length})` : ""}`}
            >
              {hubMissing ? (
                <HubNotice
                  failure={agents.failure}
                  onRetry={reloadAll}
                  text={all.hub.needAgents}
                />
              ) : hubDown ? (
                <StateBlock error={agents.error} onRetry={reloadAll} />
              ) : agents.loading && !agents.data ? (
                <StateBlock loading />
              ) : !agents.data?.length ? (
                <p className="text-sm text-mist-500">{t.noAgents}</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="text-xs text-mist-500">
                      <tr>
                        <th className="py-1 pr-3 font-medium">
                          {all.common.device}
                        </th>
                        <th className="py-1 pr-3 font-medium">{t.address}</th>
                        <th className="py-1 pr-3 font-medium">{t.version}</th>
                        <th className="py-1 pr-3 font-medium">{t.lastSeen}</th>
                        <th className="py-1 pr-3 font-medium">{t.tools}</th>
                        <th className="py-1 pr-3 text-right font-medium">
                          {t.uploads}
                        </th>
                        <th className="py-1 font-medium">{t.lastResult}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-mist-100">
                      {agents.data.map((a) => {
                        const stale =
                          Date.now() - new Date(a.lastSeen).getTime() >
                          7 * 86400_000;
                        return (
                          <tr key={a.device}>
                            <td className="py-1.5 pr-3 font-medium text-mist-800">
                              {a.device}
                            </td>
                            <td className="py-1.5 pr-3 font-mono text-xs text-mist-600">
                              {a.remote}
                            </td>
                            <td className="py-1.5 pr-3 text-mist-600">
                              {a.agentVersion || "—"}
                            </td>
                            <td
                              className={`py-1.5 pr-3 ${stale ? "text-amber-700" : "text-mist-700"}`}
                              title={dateTime(a.lastSeen)}
                            >
                              {ago(i18n, a.lastSeen)}
                              {stale && ` ${t.stale}`}
                            </td>
                            <td className="py-1.5 pr-3 text-xs text-mist-600">
                              {a.tools && Object.keys(a.tools).length
                                ? Object.entries(a.tools)
                                    .map(([k, v]) => `${k} ${v}`)
                                    .join(", ")
                                : "—"}
                            </td>
                            <td className="py-1.5 pr-3 text-right text-mist-700 tabular-nums">
                              {a.uploads}
                            </td>
                            <td className="py-1.5">
                              <Status s={a.lastStatus} />
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>

            <Card
              title={t.jobs}
              action={
                busy && (
                  <span className="text-xs text-blue-700">{t.processing}</span>
                )
              }
            >
              {isHubMissing(jobs.failure) ? (
                <p className="text-sm text-mist-500">{t.jobsNoHub}</p>
              ) : jobs.error && !jobs.data ? (
                <p className="text-sm text-red-700">{jobs.error}</p>
              ) : !jobs.data?.length ? (
                <p className="text-sm text-mist-500">{t.noJobs}</p>
              ) : (
                <ul className="divide-y divide-mist-100">
                  {jobs.data.slice(0, 50).map((j) => (
                    <li key={j.id} className="flex flex-col gap-1 py-2 text-sm">
                      <div className="flex flex-wrap items-center gap-2">
                        <Status s={j.status} title={j.error} />
                        <span className="font-medium text-mist-800">
                          {j.kind === "agent"
                            ? j.device || t.jobAgent
                            : `${t.jobImport} · ${j.source ?? ""}`}
                        </span>
                        {j.kind === "import" && j.device && (
                          <span className="text-mist-500">→ {j.device}</span>
                        )}
                        <span className="text-xs text-mist-500">
                          {bytes(i18n, j.bytes)}
                        </span>
                        <span
                          className="ml-auto text-xs text-mist-500"
                          title={dateTime(j.created)}
                        >
                          {ago(i18n, j.created)}
                        </span>
                      </div>
                      {j.error && (
                        <p className="text-xs break-words text-red-700">
                          {j.error}
                        </p>
                      )}
                      {j.summary && j.summary.results.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {j.summary.results.map((r) => (
                            <span
                              key={r.source}
                              title={r.detail}
                              className={`rounded px-1.5 py-0.5 text-xs ${STATUS_STYLE[r.status] ?? ""}`}
                            >
                              {r.source}
                              {r.status !== "ok" &&
                                ` · ${all.status[r.status] ?? r.status}`}
                              {r.status === "ok" &&
                                ` · ${t.seconds(dec(r.durationMs / 1000, 1))}`}
                            </span>
                          ))}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>

          <div className="flex min-w-0 flex-col gap-4">
            <Card title={t.status}>
              <ul className="space-y-1.5 text-sm">
                {(
                  [
                    [
                      t.dataSource,
                      status
                        ? {
                            ok: true,
                            detail:
                              status.source === "mock"
                                ? t.demoDataset
                                : "Memgraph",
                          }
                        : null,
                    ],
                    [t.graphDb, status?.graph],
                    [t.hub, status?.hub],
                    [t.aiModel, status?.ai],
                  ] as const
                ).map(([label, c]) => (
                  <li key={label} className="flex items-start gap-2">
                    <span
                      className={`mt-1.5 size-2 shrink-0 rounded-full ${!c ? "bg-mist-300" : c.ok ? "bg-green-600" : "bg-red-600"}`}
                    />
                    <span className="w-28 shrink-0 text-mist-600">{label}</span>
                    <span className="min-w-0 break-words text-mist-800">
                      {c ? (
                        c.ok ? (
                          c.detail
                        ) : (
                          <span className="text-red-700">{c.detail}</span>
                        )
                      ) : (
                        t.checking
                      )}
                    </span>
                  </li>
                ))}
              </ul>
            </Card>

            <Card title={t.importFile}>
              {hubMissing && (
                <p className="mb-3 text-xs text-mist-500">{t.importNoHub}</p>
              )}
              {admin ? (
                <ImportForm onDone={reloadAll} disabled={hubMissing} />
              ) : (
                <p className="text-sm text-mist-600">{t.adminOnly}</p>
              )}
            </Card>

            <Card title={t.enroll}>
              <div className="flex flex-col gap-2 text-sm text-mist-700">
                <p>
                  {rich(t.step1, {
                    link: (c) => (
                      <Link href="/tools" className="underline">
                        {c}
                      </Link>
                    ),
                  })}
                </p>
                <p>{t.step2}</p>
                <Code>{`export ITOPSY_SERVER_URL=http://${origin}:8090
export ITOPSY_SERVER_TOKEN=${t.tokenPlaceholder}
export ITOPSY_AGENT_INTERVAL=6h   # ${t.intervalComment}
./itopsy-collector`}</Code>
                <p>{t.container}</p>
                <Code>{`podman-compose --profile agent up -d agent`}</Code>
                <p className="text-xs text-mist-500">{rich(t.collect)}</p>
              </div>
            </Card>
          </div>
        </div>
      </Container>
    </>
  );
}
