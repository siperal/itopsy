// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

// Connectors the hub runs on a schedule (collector/internal/hub/connectors.go):
// Entra ID through AzureHound, and AWS, Azure resources and GCP (built in).

import HubNotice, { isHubMissing } from "@/components/HubNotice";
import StateBlock from "@/components/StateBlock";
import { rich, useI18n } from "@/lib/i18n/client";
import type { ConnectorStatus, IntegrationsResponse, IntegrationView } from "@/lib/tickets";
import { useFetch } from "@/lib/useFetch";
import { ChevronDownIcon } from "@heroicons/react/24/outline";
import Link from "next/link";
import { useState, type ReactNode } from "react";

const input = "w-full rounded-md border border-mist-300 bg-white px-2 py-1.5 text-sm";
const INTERVALS = [1, 6, 12, 24, 48, 168];
type Id = "entra" | "aws" | "azure" | "gcp";

/** Header, enable switch, interval, status and actions shared by every connector. */
function ConnectorCard({
  id,
  title,
  subtitle,
  help,
  view,
  body,
  children,
  onSaved,
}: {
  id: Id;
  title: string;
  subtitle: string;
  help: string;
  view?: IntegrationView;
  /** The connector's own settings and secrets, for the PUT body. */
  body: () => Record<string, unknown>;
  children: ReactNode;
  onSaved: () => void;
}) {
  const { t: all, dateTime } = useI18n();
  const t = all.connectors;
  const tk = all.ticketing;
  const [open, setOpen] = useState(false);
  const [enabled, setEnabled] = useState(view?.enabled ?? false);
  const [intervalHours, setIntervalHours] = useState(view?.intervalHours ?? 24);
  const [busy, setBusy] = useState<"" | "save" | "check" | "run">("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string }>();
  const status = useFetch<{ connectors: Record<string, ConnectorStatus> }>(open ? "/api/connectors" : null);

  const call = async (kind: "save" | "check" | "run") => {
    setBusy(kind);
    setMsg(undefined);
    try {
      if (kind === "save") {
        const r = await fetch(`/api/integrations/${id}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ enabled, intervalHours, ...body() }),
        });
        const res = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(res.error ?? `${r.status}`);
        setMsg({ ok: true, text: tk.saved });
        onSaved();
      } else if (kind === "check") {
        const r = await fetch(`/api/integrations/${id}/test`, { method: "POST" });
        const res = await r.json().catch(() => ({}));
        setMsg(res.ok ? { ok: true, text: t.checked } : { ok: false, text: res.error ?? `${r.status}` });
      } else {
        const r = await fetch(`/api/connectors/${id}/run`, { method: "POST" });
        const res = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(res.error ?? `${r.status}`);
        setMsg({ ok: true, text: t.started });
        status.reload();
      }
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy("");
    }
  };

  const remove = async () => {
    if (!confirm(tk.removeConfirm(title))) return;
    await fetch(`/api/integrations/${id}`, { method: "DELETE" });
    onSaved();
  };

  const st = status.data?.connectors?.[id];
  return (
    <div className="rounded-xl border border-mist-200 bg-white shadow-sm">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-4 py-3 text-left" aria-expanded={open}>
        <span className="text-lg font-medium text-mist-800">{title}</span>
        <span className={`rounded px-1.5 py-0.5 text-xs font-medium ${!view ? "bg-mist-100 text-mist-500" : view.enabled ? "bg-green-100 text-green-800" : "bg-mist-100 text-mist-600"}`}>
          {!view ? tk.notConfigured : view.enabled ? tk.enabled : tk.disabled}
        </span>
        <span className="text-sm text-mist-500">{subtitle}</span>
        <ChevronDownIcon className={`ml-auto size-4 shrink-0 text-mist-500 transition-transform ${open ? "rotate-180" : ""}`} />
      </button>
      {open && (
        <div className="flex flex-col gap-4 border-t border-mist-100 px-4 py-4 text-sm text-mist-700">
          <p className="text-mist-600">
            {rich(help, {
              link: (c) => (
                <Link href="/tools" className="underline">
                  {c}
                </Link>
              ),
            })}
          </p>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> {tk.enabled}
          </label>
          <div className="grid gap-3 sm:grid-cols-2">
            {children}
            <label className="flex flex-col gap-1">
              {t.interval}
              <select className={input} value={intervalHours} onChange={(e) => setIntervalHours(Number(e.target.value))}>
                {INTERVALS.map((h) => (
                  <option key={h} value={h}>
                    {t.hours(h)}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {st && (
            <p className="text-xs text-mist-500">
              {st.running && <span className="text-mist-700">{t.running} · </span>}
              {t.lastRun}: {st.lastRun ? dateTime(st.lastRun) : "–"} · {t.next}: {st.next ? dateTime(st.next) : "–"}
              {st.lastError && (
                <span className="text-red-700">
                  {" "}
                  · {t.lastError}: {st.lastError}
                </span>
              )}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button onClick={() => call("save")} disabled={busy !== ""} className="rounded-md bg-cta px-3 py-1.5 text-white hover:bg-cta-hover disabled:opacity-50">
              {busy === "save" ? tk.saving : tk.save}
            </button>
            <button onClick={() => call("check")} disabled={busy !== "" || !view} className="rounded-md border border-mist-300 px-3 py-1.5 hover:bg-mist-100 disabled:opacity-50">
              {t.check}
            </button>
            <button onClick={() => call("run")} disabled={busy !== "" || !view || st?.running} className="rounded-md border border-mist-300 px-3 py-1.5 hover:bg-mist-100 disabled:opacity-50">
              {busy === "run" || st?.running ? t.running : t.runNow}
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

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      {label}
      {children}
    </label>
  );
}

function SecretInput({ value, onChange, set, disabled }: { value: string; onChange: (v: string) => void; set?: boolean; disabled: boolean }) {
  const tk = useI18n().t.ticketing;
  return (
    <input
      type="password"
      autoComplete="new-password"
      disabled={disabled}
      className={input}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={set ? tk.secretSet : tk.secretUnset}
    />
  );
}

function EntraForm({ view, secretsAvailable, onSaved }: { view?: IntegrationView; secretsAvailable: boolean; onSaved: () => void }) {
  const t = useI18n().t.connectors;
  const [tenant, setTenant] = useState(view?.tenant ?? "");
  const [appId, setAppId] = useState(view?.appId ?? "");
  const [secret, setSecret] = useState("");
  return (
    <ConnectorCard
      id="entra"
      title={t.entraTitle}
      subtitle={t.entraSubtitle}
      help={t.entraHelp}
      view={view}
      onSaved={onSaved}
      body={() => ({ tenant: tenant.trim(), appId: appId.trim(), ...(secret ? { secrets: { secret } } : {}) })}
    >
      <Field label={t.tenant}>
        <input className={input} value={tenant} onChange={(e) => setTenant(e.target.value)} placeholder="contoso.onmicrosoft.com" maxLength={253} />
      </Field>
      <Field label={t.appId}>
        <input className={input} value={appId} onChange={(e) => setAppId(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" maxLength={36} />
      </Field>
      <Field label={t.secret}>
        <SecretInput value={secret} onChange={setSecret} set={view?.secrets?.secret} disabled={!secretsAvailable} />
      </Field>
    </ConnectorCard>
  );
}

function AwsForm({ view, secretsAvailable, onSaved }: { view?: IntegrationView; secretsAvailable: boolean; onSaved: () => void }) {
  const t = useI18n().t.connectors;
  const [useDefault, setUseDefault] = useState(view?.useDefaultCredentials ?? false);
  const [accessKeyId, setAccessKeyId] = useState(view?.accessKeyId ?? "");
  const [secret, setSecret] = useState("");
  const [roleArn, setRoleArn] = useState(view?.roleArn ?? "");
  const [externalId, setExternalId] = useState(view?.externalId ?? "");
  const [regions, setRegions] = useState(view?.regions ?? "");
  return (
    <ConnectorCard
      id="aws"
      title={t.awsTitle}
      subtitle={t.awsSubtitle}
      help={t.awsHelp}
      view={view}
      onSaved={onSaved}
      body={() => ({
        useDefaultCredentials: useDefault,
        accessKeyId: useDefault ? "" : accessKeyId.trim(),
        roleArn: roleArn.trim(),
        externalId: externalId.trim(),
        regions: regions.trim(),
        ...(secret && !useDefault ? { secrets: { secretAccessKey: secret } } : {}),
      })}
    >
      <label className="flex items-center gap-2 sm:col-span-2">
        <input type="checkbox" checked={useDefault} onChange={(e) => setUseDefault(e.target.checked)} /> {t.useDefault}
      </label>
      {!useDefault && (
        <>
          <Field label={t.accessKeyId}>
            <input className={input} value={accessKeyId} onChange={(e) => setAccessKeyId(e.target.value)} placeholder="AKIA…" maxLength={128} />
          </Field>
          <Field label={t.secretAccessKey}>
            <SecretInput value={secret} onChange={setSecret} set={view?.secrets?.secretAccessKey} disabled={!secretsAvailable} />
          </Field>
        </>
      )}
      <Field label={t.roleArn}>
        <input className={input} value={roleArn} onChange={(e) => setRoleArn(e.target.value)} placeholder="arn:aws:iam::123456789012:role/itopsy-audit" maxLength={600} />
      </Field>
      <Field label={t.externalId}>
        <input className={input} value={externalId} onChange={(e) => setExternalId(e.target.value)} maxLength={1224} />
      </Field>
      <Field label={t.regions}>
        <input className={input} value={regions} onChange={(e) => setRegions(e.target.value)} placeholder="eu-west-1, us-east-1" maxLength={1000} />
      </Field>
    </ConnectorCard>
  );
}

function AzureForm({ view, secretsAvailable, onSaved }: { view?: IntegrationView; secretsAvailable: boolean; onSaved: () => void }) {
  const t = useI18n().t.connectors;
  const [managed, setManaged] = useState(view?.useManagedIdentity ?? false);
  const [tenant, setTenant] = useState(view?.tenant ?? "");
  const [appId, setAppId] = useState(view?.appId ?? "");
  const [secret, setSecret] = useState("");
  const [subscriptions, setSubscriptions] = useState(view?.subscriptions ?? "");
  return (
    <ConnectorCard
      id="azure"
      title={t.azureTitle}
      subtitle={t.azureSubtitle}
      help={t.azureHelp}
      view={view}
      onSaved={onSaved}
      body={() => ({
        useManagedIdentity: managed,
        tenant: managed ? "" : tenant.trim(),
        appId: managed ? "" : appId.trim(),
        subscriptions: subscriptions.trim(),
        ...(secret && !managed ? { secrets: { clientSecret: secret } } : {}),
      })}
    >
      <label className="flex items-center gap-2 sm:col-span-2">
        <input type="checkbox" checked={managed} onChange={(e) => setManaged(e.target.checked)} /> {t.useManagedIdentity}
      </label>
      {!managed && (
        <>
          <Field label={t.tenantId}>
            <input className={input} value={tenant} onChange={(e) => setTenant(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" maxLength={36} />
          </Field>
          <Field label={t.appId}>
            <input className={input} value={appId} onChange={(e) => setAppId(e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" maxLength={36} />
          </Field>
          <Field label={t.secret}>
            <SecretInput value={secret} onChange={setSecret} set={view?.secrets?.clientSecret} disabled={!secretsAvailable} />
          </Field>
        </>
      )}
      <Field label={t.subscriptions}>
        <input className={input} value={subscriptions} onChange={(e) => setSubscriptions(e.target.value)} maxLength={4000} />
      </Field>
    </ConnectorCard>
  );
}

function GcpForm({ view, secretsAvailable, onSaved }: { view?: IntegrationView; secretsAvailable: boolean; onSaved: () => void }) {
  const t = useI18n().t.connectors;
  const tk = useI18n().t.ticketing;
  const [metadata, setMetadata] = useState(view?.useMetadataServer ?? false);
  const [key, setKey] = useState("");
  const [projects, setProjects] = useState(view?.projects ?? "");
  return (
    <ConnectorCard
      id="gcp"
      title={t.gcpTitle}
      subtitle={t.gcpSubtitle}
      help={t.gcpHelp}
      view={view}
      onSaved={onSaved}
      body={() => ({
        useMetadataServer: metadata,
        projects: projects.trim(),
        ...(key.trim() && !metadata ? { secrets: { serviceAccountKey: key.trim() } } : {}),
      })}
    >
      <label className="flex items-center gap-2 sm:col-span-2">
        <input type="checkbox" checked={metadata} onChange={(e) => setMetadata(e.target.checked)} /> {t.useMetadataServer}
      </label>
      {!metadata && (
        <label className="flex flex-col gap-1 sm:col-span-2">
          {t.serviceAccountKey}
          <textarea
            className={`${input} h-24 font-mono text-xs`}
            value={key}
            onChange={(e) => setKey(e.target.value)}
            disabled={!secretsAvailable}
            spellCheck={false}
            autoComplete="off"
            maxLength={16384}
            placeholder={view?.secrets?.serviceAccountKey ? tk.secretSet : '{"type": "service_account", …}'}
          />
        </label>
      )}
      <Field label={t.projects}>
        <input className={input} value={projects} onChange={(e) => setProjects(e.target.value)} maxLength={4000} />
      </Field>
    </ConnectorCard>
  );
}

export default function ConnectorSettings({ admin }: { admin: boolean }) {
  const { t: all } = useI18n();
  const tk = all.ticketing;
  const res = useFetch<IntegrationsResponse>(admin ? "/api/integrations" : null);
  if (!admin) return <p className="text-sm text-mist-500">{tk.adminOnly}</p>;
  if (isHubMissing(res.failure)) return <HubNotice failure={res.failure} onRetry={res.reload} text={tk.needHub} />;
  if (!res.data) return <StateBlock loading={res.loading} error={res.error} />;
  const by = (id: Id) => res.data!.integrations.find((i) => i.id === id);
  const entra = by("entra");
  const aws = by("aws");
  const azure = by("azure");
  const gcp = by("gcp");
  return (
    <div className="flex flex-col gap-4">
      {!res.data.secretsAvailable && (
        <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-800">{rich(tk.noSecretsKey)}</p>
      )}
      {/* Remount after a save, so the form shows what the hub stored. */}
      <AwsForm key={`aws:${aws?.updated ?? ""}`} view={aws} secretsAvailable={res.data.secretsAvailable} onSaved={res.reload} />
      <AzureForm key={`azure:${azure?.updated ?? ""}`} view={azure} secretsAvailable={res.data.secretsAvailable} onSaved={res.reload} />
      <GcpForm key={`gcp:${gcp?.updated ?? ""}`} view={gcp} secretsAvailable={res.data.secretsAvailable} onSaved={res.reload} />
      <EntraForm key={`entra:${entra?.updated ?? ""}`} view={entra} secretsAvailable={res.data.secretsAvailable} onSaved={res.reload} />
    </div>
  );
}
