// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

// Settings of Jira, ServiceNow and the webhook, and the list of tickets.
// Credentials are write-only: the hub only says whether one is stored.

import HubNotice, { isHubMissing } from "@/components/HubNotice";
import StateBlock from "@/components/StateBlock";
import TicketBadge from "@/components/TicketBadge";
import { rich, useI18n } from "@/lib/i18n/client";
import type { IntegrationsResponse, IntegrationView, TicketsResponse } from "@/lib/tickets";
import ReportSettings from "@/components/ReportSettings";
import { useFetch } from "@/lib/useFetch";
import { ArrowPathIcon, ChevronDownIcon } from "@heroicons/react/24/outline";
import { useState } from "react";

type Id = Exclude<IntegrationView["id"], "report" | "entra" | "aws" | "azure" | "gcp">;
type Values = Record<string, string>;

const SEVS = ["Critical", "High", "Medium", "Low"];
const EVENTS = ["new", "resolved", "verified", "regressed"];
const SECRETS: Record<Id, string[]> = { jira: ["token"], servicenow: ["password", "token"], webhook: ["url", "secret"] };

/** Text fields per integration, in form order. */
const FIELDS: Record<Id, string[]> = {
  jira: ["url", "email", "project", "issueType", "labels", "reopenTransition"],
  servicenow: ["url", "username", "table", "assignmentGroup", "category", "reopenState"],
  webhook: [],
};

const input = "w-full rounded-md border border-mist-300 bg-white px-2 py-1.5 text-sm";

function initial(v: IntegrationView | undefined): Values {
  const out: Values = {};
  if (!v) return out;
  for (const [k, x] of Object.entries(v)) {
    if (typeof x === "string") out[k] = x;
    if (typeof x === "number") out[k] = String(x);
  }
  out.labels = (v.labels ?? []).join(", ");
  for (const s of SEVS) out[`prio_${s}`] = v.priorities?.[s] ?? "";
  return out;
}

function Form({ id, view, secretsAvailable, onSaved }: { id: Id; view?: IntegrationView; secretsAvailable: boolean; onSaved: () => void }) {
  const { t: all } = useI18n();
  const t = all.ticketing;
  const labels: Record<string, string> = { ...t.jira, ...t.servicenow, url: id === "webhook" ? t.webhook.url : t.url };
  const [open, setOpen] = useState(false);
  const [enabled, setEnabled] = useState(view?.enabled ?? false);
  const [vals, setVals] = useState<Values>(() => ({ deployment: "cloud", table: "incident", format: "generic", ...initial(view) }));
  const [secrets, setSecrets] = useState<Values>({});
  const [auto, setAuto] = useState(view?.auto ?? { enabled: false, minSeverity: "Critical", maxPerDay: 20 });
  const [events, setEvents] = useState<string[]>(view?.events ?? EVENTS);
  const [busy, setBusy] = useState<"" | "save" | "test">("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>();
  const set = (k: string, v: string) => setVals((x) => ({ ...x, [k]: v }));
  const title = id === "jira" ? t.jira.title : id === "servicenow" ? t.servicenow.title : t.webhook.title;

  const save = async () => {
    setBusy("save");
    setMsg(undefined);
    const body: Record<string, unknown> = { enabled };
    if (id !== "webhook") {
      for (const f of FIELDS[id]) if (f !== "labels") body[f] = vals[f] || undefined;
      body.auto = { ...auto, maxPerDay: Number(auto.maxPerDay) || 20 };
      body.syncMinutes = Number(vals.syncMinutes) || undefined;
    }
    if (id === "jira") {
      body.deployment = vals.deployment;
      body.labels = (vals.labels ?? "").split(",").map((s) => s.trim()).filter(Boolean);
      const prio: Record<string, string> = {};
      for (const s of SEVS) if (vals[`prio_${s}`]?.trim()) prio[s] = vals[`prio_${s}`].trim();
      body.priorities = prio;
    }
    if (id === "webhook") {
      body.format = vals.format;
      body.events = events;
      body.minSeverity = vals.minSeverity || "High";
    }
    const entered = Object.fromEntries(Object.entries(secrets).filter(([, v]) => v.trim() !== ""));
    if (Object.keys(entered).length) body.secrets = entered;
    try {
      const r = await fetch(`/api/integrations/${id}`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const res = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(res.error ?? `${r.status}`);
      setSecrets({});
      setMsg({ ok: true, text: t.saved });
      onSaved();
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy("");
    }
  };

  const test = async () => {
    setBusy("test");
    setMsg(undefined);
    try {
      const r = await fetch(`/api/integrations/${id}/test`, { method: "POST" });
      const res = await r.json().catch(() => ({}));
      setMsg(res.ok ? { ok: true, text: t.testOk } : { ok: false, text: res.error ?? `${r.status}` });
    } finally {
      setBusy("");
    }
  };

  const remove = async () => {
    if (!confirm(t.removeConfirm(title))) return;
    await fetch(`/api/integrations/${id}`, { method: "DELETE" });
    onSaved();
  };

  const field = (f: string) => (
    <label key={f} className="flex flex-col gap-1 text-sm text-mist-700">
      {labels[f] ?? f}
      <input className={input} value={vals[f] ?? ""} onChange={(e) => set(f, e.target.value)} maxLength={500} />
      {f === "table" && <span className="text-xs text-mist-500">{t.servicenow.tableHint}</span>}
    </label>
  );
  const secret = (f: string) => {
    const label = id === "webhook" ? (f === "url" ? t.webhook.url : t.webhook.secret) : id === "jira" ? t.jira.token : f === "password" ? t.servicenow.password : t.servicenow.token;
    return (
      <label key={f} className="flex flex-col gap-1 text-sm text-mist-700">
        {label}
        <input
          type="password"
          autoComplete="new-password"
          disabled={!secretsAvailable}
          className={input}
          value={secrets[f] ?? ""}
          onChange={(e) => setSecrets((x) => ({ ...x, [f]: e.target.value }))}
          placeholder={view?.secrets?.[f] ? t.secretSet : t.secretUnset}
        />
      </label>
    );
  };

  return (
    <div className="rounded-xl border border-mist-200 bg-white shadow-sm">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-4 py-3 text-left" aria-expanded={open}>
        <span className="text-lg font-medium text-mist-800">{title}</span>
        <span className={`rounded px-1.5 py-0.5 text-xs font-medium ${!view ? "bg-mist-100 text-mist-500" : view.enabled ? "bg-green-100 text-green-800" : "bg-mist-100 text-mist-600"}`}>
          {!view ? t.notConfigured : view.enabled ? t.enabled : t.disabled}
        </span>
        {id === "webhook" && <span className="text-sm text-mist-500">{t.webhook.subtitle}</span>}
        <ChevronDownIcon className={`ml-auto size-4 text-mist-500 transition-transform ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <div className="flex flex-col gap-4 border-t border-mist-100 px-4 py-4">
          <label className="flex items-center gap-2 text-sm text-mist-700">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> {t.enabled}
          </label>
          {id === "jira" && (
            <label className="flex flex-col gap-1 text-sm text-mist-700">
              {t.jira.deployment}
              <select className={input} value={vals.deployment} onChange={(e) => set("deployment", e.target.value)}>
                <option value="cloud">{t.jira.cloud}</option>
                <option value="datacenter">{t.jira.datacenter}</option>
              </select>
            </label>
          )}
          <div className="grid gap-3 md:grid-cols-2">
            {FIELDS[id].filter((f) => !(id === "jira" && f === "email" && vals.deployment === "datacenter")).map(field)}
            {SECRETS[id].map(secret)}
          </div>
          {id === "jira" && (
            <fieldset className="flex flex-col gap-1 text-sm text-mist-700">
              <legend className="mb-1">{t.jira.priorities}</legend>
              <div className="grid grid-cols-2 gap-2 md:grid-cols-4">
                {SEVS.map((s) => (
                  <label key={s} className="flex flex-col gap-0.5 text-xs text-mist-600">
                    {all.severity[s as keyof typeof all.severity]}
                    <input className={input} value={vals[`prio_${s}`] ?? ""} onChange={(e) => set(`prio_${s}`, e.target.value)} maxLength={60} />
                  </label>
                ))}
              </div>
            </fieldset>
          )}
          {id !== "webhook" && (
            <div className="flex flex-wrap items-center gap-2 text-sm text-mist-700">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={auto.enabled} onChange={(e) => setAuto({ ...auto, enabled: e.target.checked })} /> {t.auto}
              </label>
              <select className="rounded-md border border-mist-300 bg-white px-2 py-1 text-sm" value={auto.minSeverity} onChange={(e) => setAuto({ ...auto, minSeverity: e.target.value })}>
                {SEVS.map((s) => (
                  <option key={s} value={s}>
                    {all.severity[s as keyof typeof all.severity]}
                  </option>
                ))}
              </select>
              <span>· {t.autoCap}</span>
              <input type="number" min={1} max={1000} className="w-20 rounded-md border border-mist-300 px-2 py-1" value={auto.maxPerDay} onChange={(e) => setAuto({ ...auto, maxPerDay: Number(e.target.value) })} />
              <span className="ml-4">{t.sync}</span>
              <input type="number" min={2} max={1440} className="w-20 rounded-md border border-mist-300 px-2 py-1" value={vals.syncMinutes ?? "10"} onChange={(e) => set("syncMinutes", e.target.value)} />
            </div>
          )}
          {id === "webhook" && (
            <div className="flex flex-col gap-3 text-sm text-mist-700">
              <div className="flex flex-wrap items-center gap-4">
                <label className="flex items-center gap-2">
                  {t.webhook.format}
                  <select className="rounded-md border border-mist-300 bg-white px-2 py-1" value={vals.format} onChange={(e) => set("format", e.target.value)}>
                    {Object.entries(t.webhook.formats).map(([k, v]) => (
                      <option key={k} value={k}>
                        {v}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="flex items-center gap-2">
                  {t.webhook.minSeverity}
                  <select className="rounded-md border border-mist-300 bg-white px-2 py-1" value={vals.minSeverity ?? "High"} onChange={(e) => set("minSeverity", e.target.value)}>
                    {SEVS.map((s) => (
                      <option key={s} value={s}>
                        {all.severity[s as keyof typeof all.severity]}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-4">
                <span>{t.webhook.events}:</span>
                {EVENTS.map((e) => (
                  <label key={e} className="flex items-center gap-1">
                    <input type="checkbox" checked={events.includes(e)} onChange={(x) => setEvents(x.target.checked ? [...events, e] : events.filter((y) => y !== e))} />
                    {t.webhook.eventNames[e]}
                  </label>
                ))}
              </div>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button onClick={save} disabled={busy !== ""} className="rounded-md bg-cta px-3 py-1.5 text-sm text-white hover:bg-cta-hover disabled:opacity-50">
              {busy === "save" ? t.saving : t.save}
            </button>
            <button onClick={test} disabled={busy !== "" || !view} className="rounded-md border border-mist-300 px-3 py-1.5 text-sm text-mist-700 hover:bg-mist-100 disabled:opacity-50">
              {busy === "test" ? t.testing : t.test}
            </button>
            {view && (
              <button onClick={remove} className="ml-auto rounded-md px-3 py-1.5 text-sm text-red-700 hover:bg-red-50">
                {t.remove}
              </button>
            )}
            {msg && <span className={`text-sm ${msg.ok ? "text-green-700" : "text-red-700"}`}>{msg.text}</span>}
          </div>
        </div>
      )}
    </div>
  );
}

function TicketList() {
  const { t: all, dateTime } = useI18n();
  const t = all.ticketing;
  const res = useFetch<TicketsResponse>("/api/tickets");
  const [syncing, setSyncing] = useState(false);
  const sync = async () => {
    setSyncing(true);
    await fetch("/api/tickets/sync", { method: "POST" }).catch(() => undefined);
    setSyncing(false);
    res.reload();
  };
  if (!res.data) return <StateBlock loading={res.loading} error={res.error} />;
  return (
    <div className="flex flex-col gap-2">
      <div className="flex items-center gap-2">
        <h3 className="font-medium text-mist-800">{t.ticketsTitle}</h3>
        <button onClick={sync} disabled={syncing} className="ml-auto flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1 text-sm text-mist-700 hover:bg-mist-100 disabled:opacity-50">
          <ArrowPathIcon className={`size-4 ${syncing ? "animate-spin" : ""}`} /> {syncing ? t.syncing : t.syncNow}
        </button>
      </div>
      {res.data.tickets.length === 0 ? (
        <p className="text-sm text-mist-500">{t.noTickets}</p>
      ) : (
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-mist-500">
            <tr>
              <th className="py-1 font-medium">{t.ticket}</th>
              <th className="py-1 font-medium">{t.finding}</th>
              <th className="py-1 font-medium">{t.trackerState}</th>
              <th className="py-1 font-medium">{t.lastSync}</th>
            </tr>
          </thead>
          <tbody className="text-mist-700">
            {res.data.tickets.map((tk) => (
              <tr key={tk.id} className="border-t border-mist-100 align-top">
                <td className="py-1.5 whitespace-nowrap">
                  <TicketBadge ticket={tk} />
                </td>
                <td className="py-1.5">
                  <a href={`/mitigations#${encodeURIComponent(tk.findingId)}`} className="hover:underline">
                    {tk.title}
                  </a>
                  {tk.lastError && <div className="text-xs text-red-700">{t.error}: {tk.lastError}</div>}
                </td>
                <td className="py-1.5">{tk.remoteState ?? "–"}</td>
                <td className="py-1.5 whitespace-nowrap">{tk.lastSync ? dateTime(tk.lastSync) : "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

export default function TrackerSettings({ admin }: { admin: boolean }) {
  const t = useI18n().t.ticketing;
  const res = useFetch<IntegrationsResponse>(admin ? "/api/integrations" : null);
  if (!admin) return <p className="text-sm text-mist-500">{t.adminOnly}</p>;
  if (isHubMissing(res.failure)) return <HubNotice failure={res.failure} onRetry={res.reload} text={t.needHub} />;
  if (!res.data) return <StateBlock loading={res.loading} error={res.error} />;
  const byId = Object.fromEntries(res.data.integrations.map((i) => [i.id, i]));
  return (
    <div className="flex flex-col gap-4">
      {!res.data.secretsAvailable && (
        <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-800">{rich(t.noSecretsKey)}</p>
      )}
      {(["jira", "servicenow", "webhook"] as Id[]).map((id) => (
        // Remount after a save, so the form shows what the hub stored.
        <Form key={`${id}:${byId[id]?.updated ?? ""}`} id={id} view={byId[id]} secretsAvailable={res.data!.secretsAvailable} onSaved={res.reload} />
      ))}
      <ReportSettings key={`report:${byId.report?.updated ?? ""}`} view={byId.report} smtpConfigured={res.data.smtpConfigured} onSaved={res.reload} />
      <TicketList />
    </div>
  );
}
