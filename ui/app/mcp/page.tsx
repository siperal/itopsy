// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import Container from "@/components/Container";
import PageEntry from "@/components/PageEntry";
import Sidebar from "@/components/Sidebar";
import HubNotice, { isHubMissing } from "@/components/HubNotice";
import StateBlock from "@/components/StateBlock";
import { rich, useI18n } from "@/lib/i18n/client";
import { useFetch } from "@/lib/useFetch";
import { isAdmin, useMe } from "@/lib/useMe";
import { CommandLineIcon, KeyIcon, TrashIcon } from "@heroicons/react/24/outline";
import { useState, useSyncExternalStore } from "react";

interface ApiToken {
  id: string;
  name: string;
  role: "viewer" | "admin";
  hint: string;
  createdBy?: string;
  created: string;
  expires?: string;
  lastUsed?: string;
}

const TOOLS = [
  "inventory_summary",
  "list_findings",
  "get_finding",
  "findings_diff",
  "search_nodes",
  "get_node",
  "neighbors",
  "host_exposure",
  "component_usage",
  "identity_analysis",
  "shortest_paths",
  "run_cypher",
] as const;

function CopyBlock({ text }: { text: string }) {
  const t = useI18n().t.mcp;
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex items-start gap-2 rounded-md border border-mist-200 bg-mist-50 p-2">
      <pre className="min-w-0 flex-1 overflow-x-auto text-xs whitespace-pre text-mist-800">{text}</pre>
      <button
        onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(true))}
        onBlur={() => setCopied(false)}
        className="shrink-0 rounded border border-mist-200 bg-white px-2 py-0.5 text-xs text-mist-700 hover:bg-mist-100"
      >
        {copied ? t.copied : t.copy}
      </button>
    </div>
  );
}

function Tokens() {
  const { t: all, dateTime } = useI18n();
  const t = all.mcp;
  const res = useFetch<{ tokens: ApiToken[] }>("/api/tokens");
  const [name, setName] = useState("");
  const [role, setRole] = useState<"viewer" | "admin">("viewer");
  const [days, setDays] = useState("90");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [secret, setSecret] = useState<string>();
  const [now] = useState(() => Date.now());

  if (isHubMissing(res.failure)) return <HubNotice failure={res.failure} onRetry={res.reload} text={t.needHub} />;

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    setSecret(undefined);
    try {
      const r = await fetch("/api/tokens", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, role, expiresInDays: Number(days) }),
      });
      const body = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(body.error ?? `${r.status}`);
      setSecret(body.secret);
      setName("");
      res.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (tok: ApiToken) => {
    if (!confirm(t.revokeConfirm(tok.name))) return;
    const r = await fetch(`/api/tokens/${tok.id}`, { method: "DELETE" });
    if (!r.ok) setError((await r.json().catch(() => ({}))).error ?? `${r.status}`);
    res.reload();
  };

  return (
    <div className="flex flex-col gap-4">
      <form onSubmit={create} className="flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1 text-sm text-mist-700">
          {t.name}
          <input
            required
            maxLength={80}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t.namePlaceholder}
            className="w-64 rounded-md border border-mist-300 bg-white px-2 py-1.5"
          />
        </label>
        <label className="flex flex-col gap-1 text-sm text-mist-700">
          {t.role}
          <select value={role} onChange={(e) => setRole(e.target.value as "viewer" | "admin")} className="rounded-md border border-mist-300 bg-white px-2 py-1.5">
            <option value="viewer">{t.roles.viewer}</option>
            <option value="admin">{t.roles.admin}</option>
          </select>
        </label>
        <label className="flex flex-col gap-1 text-sm text-mist-700">
          {t.expires}
          <select value={days} onChange={(e) => setDays(e.target.value)} className="rounded-md border border-mist-300 bg-white px-2 py-1.5">
            {["30", "90", "365", "0"].map((d) => (
              <option key={d} value={d}>
                {t.expiryOptions[d]}
              </option>
            ))}
          </select>
        </label>
        <button disabled={busy} className="rounded-md bg-cta px-3 py-1.5 text-sm text-white hover:bg-cta-hover disabled:opacity-50">
          {busy ? t.creating : t.create}
        </button>
      </form>
      {error && <p className="text-sm text-red-700">{error}</p>}
      {secret && (
        <div className="flex flex-col gap-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          <p>{t.newToken}</p>
          <CopyBlock text={secret} />
        </div>
      )}
      {res.error && !res.data ? (
        <StateBlock error={res.error} onRetry={res.reload} />
      ) : !res.data ? (
        <StateBlock loading />
      ) : res.data.tokens.length === 0 ? (
        <p className="text-sm text-mist-500">{t.none}</p>
      ) : (
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-mist-500">
            <tr>
              <th className="py-1 font-medium">{t.name}</th>
              <th className="py-1 font-medium">{t.role}</th>
              <th className="py-1 font-medium">{t.created}</th>
              <th className="py-1 font-medium">{t.expires}</th>
              <th className="py-1 font-medium">{t.lastUsed}</th>
              <th />
            </tr>
          </thead>
          <tbody className="text-mist-700">
            {res.data.tokens.map((tok) => (
              <tr key={tok.id} className="border-t border-mist-100">
                <td className="py-1.5">
                  {tok.name} <code className="text-xs text-mist-400">{tok.hint}…</code>
                </td>
                <td>{tok.role}</td>
                <td>
                  {dateTime(tok.created)}
                  {tok.createdBy && <span className="text-xs text-mist-400"> {t.by} {tok.createdBy}</span>}
                </td>
                <td>
                  {!tok.expires ? t.never : new Date(tok.expires).getTime() <= now ? <span className="text-red-700">{t.expired}</span> : dateTime(tok.expires)}
                </td>
                <td>{tok.lastUsed ? dateTime(tok.lastUsed) : t.never}</td>
                <td className="text-right">
                  <button onClick={() => revoke(tok)} title={t.revoke} aria-label={`${t.revoke}: ${tok.name}`} className="rounded p-1 text-mist-500 hover:bg-red-50 hover:text-red-700">
                    <TrashIcon className="size-4" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

const noSubscribe = () => () => {};

export default function McpView() {
  const t = useI18n().t.mcp;
  const admin = isAdmin(useMe());
  const origin = useSyncExternalStore(
    noSubscribe,
    () => window.location.origin,
    () => "",
  );
  const endpoint = `${origin}/api/mcp`;

  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry title={t.title} icon={CommandLineIcon} subtitle={t.subtitle} />
        <div className="flex max-w-5xl flex-col gap-6 p-6">
          <section className="flex flex-col gap-3">
            <h2 className="font-medium text-mist-800">{t.endpoint}</h2>
            <CopyBlock text={endpoint} />
            <p className="text-sm text-mist-700">{rich(t.signIn)}</p>
            <p className="text-sm text-mist-700">{rich(t.tokenSignIn)}</p>
            <h3 className="text-sm font-medium text-mist-700">{t.claudeCode}</h3>
            <CopyBlock text={`claude mcp add --transport http itopsy ${endpoint}\n# with an API token:\nclaude mcp add --transport http itopsy ${endpoint} --header "Authorization: Bearer itp_…"`} />
            <h3 className="text-sm font-medium text-mist-700">{t.jsonConfig}</h3>
            <CopyBlock
              text={JSON.stringify({ mcpServers: { itopsy: { type: "http", url: endpoint, headers: { Authorization: "Bearer itp_…" } } } }, null, 2)}
            />
          </section>

          <section className="flex flex-col gap-2">
            <h2 className="font-medium text-mist-800">{t.toolsTitle}</h2>
            <ul className="grid grid-cols-[repeat(auto-fill,minmax(20rem,1fr))] gap-x-6 gap-y-1 text-sm">
              {TOOLS.map((name) => (
                <li key={name} className="text-mist-700">
                  <code className="text-xs text-mist-800">{name}</code> · {t.tools[name]}
                </li>
              ))}
            </ul>
            <p className="rounded-lg border border-mist-200 bg-mist-50 px-3 py-2 text-sm text-mist-600">{t.untrusted}</p>
          </section>

          <section className="flex flex-col gap-3">
            <h2 className="flex items-center gap-2 font-medium text-mist-800">
              <KeyIcon className="size-5" /> {t.tokensTitle}
            </h2>
            {admin ? <Tokens /> : <p className="text-sm text-mist-500">{t.tokensAdminOnly}</p>}
          </section>
        </div>
      </Container>
    </>
  );
}
