// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

// The scheduled email report: recipients, schedule, preview and "send now".
// The hub renders and sends it (collector/internal/hub/reports.go).

import { rich, useI18n } from "@/lib/i18n/client";
import type { IntegrationView, ReportStatus } from "@/lib/tickets";
import { useFetch } from "@/lib/useFetch";
import { ChevronDownIcon } from "@heroicons/react/24/outline";
import { useState } from "react";

const SEVS = ["Critical", "High", "Medium", "Low"];
const select = "rounded-md border border-mist-300 bg-white px-2 py-1 text-sm";

export default function ReportSettings({ view, smtpConfigured, onSaved }: { view?: IntegrationView; smtpConfigured: boolean; onSaved: () => void }) {
  const { t: all, dateTime } = useI18n();
  const t = all.reports;
  const tk = all.ticketing;
  const [open, setOpen] = useState(false);
  const [enabled, setEnabled] = useState(view?.enabled ?? false);
  const [recipients, setRecipients] = useState((view?.recipients ?? []).join(", "));
  const [frequency, setFrequency] = useState(view?.frequency ?? "weekly");
  const [weekday, setWeekday] = useState(view?.weekday ?? 1);
  const [hour, setHour] = useState(view?.hour ?? 8);
  const [minSeverity, setMinSeverity] = useState(view?.minSeverity ?? "High");
  const [busy, setBusy] = useState<"" | "save" | "send">("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>();
  const status = useFetch<ReportStatus>(open ? "/api/report/status" : null);

  const save = async () => {
    setBusy("save");
    setMsg(undefined);
    const body = {
      enabled,
      recipients: recipients.split(/[,;\n]/).map((s) => s.trim()).filter(Boolean),
      frequency,
      weekday,
      hour,
      minSeverity,
    };
    try {
      const r = await fetch("/api/integrations/report", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const res = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(res.error ?? `${r.status}`);
      setMsg({ ok: true, text: tk.saved });
      onSaved();
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy("");
    }
  };

  const send = async () => {
    setBusy("send");
    setMsg(undefined);
    try {
      const r = await fetch("/api/integrations/report/test", { method: "POST" });
      const res = await r.json().catch(() => ({}));
      setMsg(res.ok ? { ok: true, text: t.sent } : { ok: false, text: res.error ?? `${r.status}` });
      status.reload();
    } finally {
      setBusy("");
    }
  };

  const remove = async () => {
    if (!confirm(tk.removeConfirm(t.title))) return;
    await fetch("/api/integrations/report", { method: "DELETE" });
    onSaved();
  };

  const st = status.data;
  return (
    <div className="rounded-xl border border-mist-200 bg-white shadow-sm">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-4 py-3 text-left" aria-expanded={open}>
        <span className="text-lg font-medium text-mist-800">{t.title}</span>
        <span className={`rounded px-1.5 py-0.5 text-xs font-medium ${!view ? "bg-mist-100 text-mist-500" : view.enabled ? "bg-green-100 text-green-800" : "bg-mist-100 text-mist-600"}`}>
          {!view ? tk.notConfigured : view.enabled ? tk.enabled : tk.disabled}
        </span>
        <span className="text-sm text-mist-500">{t.subtitle}</span>
        <ChevronDownIcon className={`ml-auto size-4 shrink-0 text-mist-500 transition-transform ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <div className="flex flex-col gap-4 border-t border-mist-100 px-4 py-4 text-sm text-mist-700">
          {!smtpConfigured && <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-800">{rich(t.noSmtp)}</p>}
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> {tk.enabled}
          </label>
          <label className="flex flex-col gap-1">
            {t.recipients}
            <input
              className="w-full rounded-md border border-mist-300 bg-white px-2 py-1.5"
              value={recipients}
              onChange={(e) => setRecipients(e.target.value)}
              placeholder="security@example.com, ciso@example.com"
              maxLength={5000}
            />
          </label>
          <div className="flex flex-wrap items-center gap-4">
            <label className="flex items-center gap-2">
              {t.frequency}
              <select className={select} value={frequency} onChange={(e) => setFrequency(e.target.value as "daily" | "weekly")}>
                <option value="daily">{t.daily}</option>
                <option value="weekly">{t.weekly}</option>
              </select>
            </label>
            {frequency === "weekly" && (
              <label className="flex items-center gap-2">
                {t.weekday}
                <select className={select} value={weekday} onChange={(e) => setWeekday(Number(e.target.value))}>
                  {t.weekdays.map((d, i) => (
                    <option key={d} value={i}>
                      {d}
                    </option>
                  ))}
                </select>
              </label>
            )}
            <label className="flex items-center gap-2">
              {t.hour}
              <select className={select} value={hour} onChange={(e) => setHour(Number(e.target.value))}>
                {Array.from({ length: 24 }, (_, h) => (
                  <option key={h} value={h}>
                    {String(h).padStart(2, "0")}:00
                  </option>
                ))}
              </select>
            </label>
            <label className="flex items-center gap-2">
              {t.minSeverity}
              <select className={select} value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)}>
                {SEVS.map((s) => (
                  <option key={s} value={s}>
                    {all.severity[s as keyof typeof all.severity]}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {st && (
            <p className="text-xs text-mist-500">
              {t.lastSent}: {st.lastSent ? dateTime(st.lastSent) : "–"} · {t.next}: {st.next ? dateTime(st.next) : "–"}
              {st.lastError && (
                <span className="text-red-700">
                  {" "}
                  · {t.lastError}: {st.lastError}
                </span>
              )}
              {" · "}
              {t.englishOnly}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button onClick={save} disabled={busy !== ""} className="rounded-md bg-cta px-3 py-1.5 text-white hover:bg-cta-hover disabled:opacity-50">
              {busy === "save" ? tk.saving : tk.save}
            </button>
            <a href="/api/report/preview" target="_blank" rel="noopener" className="rounded-md border border-mist-300 px-3 py-1.5 hover:bg-mist-100">
              {t.preview}
            </a>
            <button onClick={send} disabled={busy !== "" || !view || !smtpConfigured} className="rounded-md border border-mist-300 px-3 py-1.5 hover:bg-mist-100 disabled:opacity-50">
              {busy === "send" ? t.sending : t.sendNow}
            </button>
            {view && (
              <button onClick={remove} className="ml-auto rounded-md px-3 py-1.5 text-red-700 hover:bg-red-50">
                {tk.remove}
              </button>
            )}
            {msg && <span className={msg.ok ? "text-green-700" : "text-red-700"}>{msg.text}</span>}
          </div>
        </div>
      )}
    </div>
  );
}
