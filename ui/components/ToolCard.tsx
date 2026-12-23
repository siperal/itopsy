// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import {
  ArrowDownTrayIcon,
  ArrowTopRightOnSquareIcon,
  ArrowUpTrayIcon,
  CheckBadgeIcon,
  ExclamationTriangleIcon,
  TrashIcon,
} from "@heroicons/react/24/outline";
import { FormEvent, useState } from "react";
import { rich, useI18n } from "@/lib/i18n/client";
import { failureText } from "@/lib/utils";

export interface CatalogTool {
  name: string;
  title: string;
  description: string;
  homepage: string;
  license: string;
  kind: "binary" | "data" | "system";
  checksum: "list" | "sidecar" | "index" | "none";
  collect: string;
  note?: string;
  platforms: string[] | null;
  files?: Record<string, string>;
  releases?: string;
}

interface ToolFile {
  platform: string;
  file: string;
  sha256: string;
  size: number;
  verified: boolean;
  version: string;
  built?: string;
}

export interface ToolState {
  name: string;
  status: "installing" | "ready" | "error";
  error?: string;
  source?: "download" | "upload";
  version?: string;
  updated: string;
  files: ToolFile[] | null;
}

export interface ToolsResponse {
  catalog: CatalogTool[];
  installed: Record<string, ToolState>;
}

const PLATFORM_LABEL: Record<string, string> = {
  "linux/amd64": "Linux x64",
  "linux/arm64": "Linux ARM64",
  "windows/amd64": "Windows x64",
  "darwin/amd64": "macOS Intel",
  "darwin/arm64": "macOS Apple silicon",
};

type I18n = ReturnType<typeof useI18n>;

const platformLabel = (p: string, { t }: I18n) =>
  p === "any" ? t.tools.allPlatforms : (PLATFORM_LABEL[p] ?? p);
const bytes = (n: number, { dec }: I18n) =>
  n < 1 << 20
    ? `${dec(n / 1024, 0)} KB`
    : n < 1 << 30
      ? `${dec(n / (1 << 20), 1)} MB`
      : `${dec(n / (1 << 30), 2)} GB`;
const daysSince = (iso?: string) =>
  iso ? (Date.now() - Date.parse(iso)) / 86400_000 : NaN;

async function send(url: string, init: RequestInit): Promise<unknown> {
  const res = await fetch(url, init);
  const body = await res.json().catch(() => ({}));
  if (!res.ok)
    throw new Error(
      (body as { error?: string }).error ?? `${res.status} ${res.statusText}`,
    );
  return body;
}

function Badge({ children, cls }: { children: React.ReactNode; cls: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium ${cls}`}
    >
      {children}
    </span>
  );
}

function StatusBadge({
  st,
  kind,
}: {
  st?: ToolState;
  kind: CatalogTool["kind"];
}) {
  const t = useI18n().t.tools;
  if (kind === "system")
    return <Badge cls="bg-mist-100 text-mist-700">{t.byAgent}</Badge>;
  if (!st || (!st.files?.length && st.status !== "installing")) {
    return st?.status === "error" ? (
      <Badge cls="bg-red-100 text-red-800">{t.failed}</Badge>
    ) : (
      <Badge cls="bg-mist-100 text-mist-600">{t.notInstalled}</Badge>
    );
  }
  if (st.status === "installing")
    return <Badge cls="bg-blue-100 text-blue-800">{t.installing}</Badge>;
  return <Badge cls="bg-green-100 text-green-800">{t.ready}</Badge>;
}

function UploadForm({
  tool,
  onDone,
}: {
  tool: CatalogTool;
  onDone: () => void;
}) {
  const i18n = useI18n();
  const t = i18n.t.tools;
  const platforms = tool.platforms ?? [];
  const [platform, setPlatform] = useState(platforms[0] ?? "any");
  const [version, setVersion] = useState("");
  const [sha, setSha] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const data = tool.kind === "data";
  const expected = tool.files?.[data ? "any" : platform];

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setMsg(null);
    try {
      const q = new URLSearchParams({ filename: file.name });
      if (!data) q.set("platform", platform);
      if (version.trim()) q.set("version", version.trim());
      if (sha.trim()) q.set("sha256", sha.trim());
      await send(`/api/hub/tools/${tool.name}/upload?${q}`, {
        method: "POST",
        body: file,
      });
      setMsg({
        ok: true,
        text: t.stored,
      });
      setFile(null);
      onDone();
    } catch (err) {
      setMsg({
        ok: false,
        text: failureText(err, i18n.t),
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={submit}
      className="mt-2 flex flex-col gap-2 rounded-md border border-dashed border-mist-300 p-3 text-sm"
    >
      <p className="text-xs text-mist-600">
        {tool.releases
          ? rich(t.offlineFrom, {
              link: () => (
                <a
                  href={tool.releases}
                  target="_blank"
                  rel="noreferrer"
                  className="underline"
                >
                  {tool.releases!.replace(/^https:\/\//, "")}
                </a>
              ),
            })
          : t.offline}
        {expected && (
          <>
            {" "}
            {rich(t.expected(expected), {
              code: (c) => (
                <code className="rounded bg-mist-100 px-1">{c}</code>
              ),
            })}
          </>
        )}
      </p>
      <div className="flex flex-wrap gap-2">
        {!data && (
          <select
            value={platform}
            onChange={(e) => setPlatform(e.target.value)}
            className="rounded-md border border-mist-200 bg-white px-2 py-1"
          >
            {platforms.map((p) => (
              <option key={p} value={p}>
                {platformLabel(p, i18n)}
              </option>
            ))}
          </select>
        )}
        {!data && (
          <input
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder={t.versionPlaceholder}
            className="w-44 rounded-md border border-mist-200 px-2 py-1"
          />
        )}
        <input
          value={sha}
          onChange={(e) => setSha(e.target.value)}
          placeholder={t.shaPlaceholder}
          className="min-w-64 flex-1 rounded-md border border-mist-200 px-2 py-1 font-mono text-xs"
        />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <input
          type="file"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="text-sm file:mr-3 file:rounded-md file:border-0 file:bg-mist-100 file:px-3 file:py-1 file:text-mist-700"
        />
        <button
          type="submit"
          disabled={!file || busy}
          className="bg-cta hover:bg-cta-hover ml-auto flex items-center gap-1.5 rounded-md px-3 py-1 font-medium text-white disabled:opacity-50"
        >
          <ArrowUpTrayIcon className="size-4" /> {busy ? t.uploading : t.upload}
        </button>
      </div>
      {msg && (
        <p className={msg.ok ? "text-green-700" : "text-red-700"}>{msg.text}</p>
      )}
    </form>
  );
}

export default function ToolCard({
  tool,
  st,
  onChange,
  canEdit = true,
}: {
  tool: CatalogTool;
  st?: ToolState;
  onChange: () => void;
  /** False for read-only users: the hub refuses their changes anyway. */
  canEdit?: boolean;
}) {
  const i18n = useI18n();
  const { t: all, date } = i18n;
  const t = all.tools;
  const platforms = tool.platforms ?? [];
  const [chosen, setChosen] = useState<string[]>(
    platforms.filter((p) => p !== "any"),
  );
  const [version, setVersion] = useState("");
  const [showUpload, setShowUpload] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const managed = tool.kind !== "system";
  const installing = st?.status === "installing";
  const files = [...(st?.files ?? [])].sort(
    (a, b) => platforms.indexOf(a.platform) - platforms.indexOf(b.platform),
  );
  const db = files.find((f) => f.built);
  const age = daysSince(db?.built);

  const install = async () => {
    setBusy(true);
    setErr(null);
    try {
      const body =
        tool.kind === "data"
          ? {}
          : { version: version.trim() || undefined, platforms: chosen };
      await send(`/api/hub/tools/${tool.name}/install`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      onChange();
    } catch (e) {
      setErr(failureText(e, all));
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    if (!confirm(t.confirmRemove(tool.title))) return;
    setErr(null);
    try {
      await send(`/api/hub/tools/${tool.name}`, { method: "DELETE" });
      onChange();
    } catch (e) {
      setErr(failureText(e, all));
    }
  };

  return (
    <section className="flex flex-col gap-3 rounded-lg border border-mist-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-medium text-mist-800">{tool.title}</h2>
        <StatusBadge st={st} kind={tool.kind} />
        {st?.version && st.files?.length ? (
          <span className="text-sm text-mist-600">{st.version}</span>
        ) : null}
        <a
          href={tool.homepage}
          target="_blank"
          rel="noreferrer"
          className="ml-auto flex items-center gap-1 text-xs text-mist-500 hover:text-mist-700"
          title={t.homepage}
        >
          {tool.license} <ArrowTopRightOnSquareIcon className="size-3.5" />
        </a>
      </div>
      <p className="text-sm text-mist-700">{tool.description}</p>
      {tool.note && <p className="text-xs text-mist-500">{tool.note}</p>}
      {managed && (
        <p
          className={`flex items-center gap-1 text-xs ${tool.checksum === "none" ? "text-amber-700" : "text-mist-500"}`}
        >
          {tool.checksum === "none" ? (
            <ExclamationTriangleIcon className="size-4" />
          ) : (
            <CheckBadgeIcon className="size-4" />
          )}
          {t.checksum[tool.checksum]}
        </p>
      )}

      {db && age > 7 && (
        <p className="flex items-center gap-1.5 rounded-md bg-amber-50 px-2 py-1.5 text-xs text-amber-800">
          <ExclamationTriangleIcon className="size-4" />{" "}
          {t.old(Math.floor(age))}
        </p>
      )}
      {st?.error && (
        <p className="rounded-md bg-red-50 px-2 py-1.5 text-xs break-words text-red-800">
          {st.error}
        </p>
      )}
      {err && (
        <p className="rounded-md bg-red-50 px-2 py-1.5 text-xs break-words text-red-800">
          {err}
        </p>
      )}

      {files.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-mist-500">
              <tr>
                <th className="py-1 pr-3 font-medium">{t.platform}</th>
                <th className="py-1 pr-3 font-medium">{t.version}</th>
                <th className="py-1 pr-3 font-medium">{t.size}</th>
                <th className="py-1 pr-3 font-medium">SHA-256</th>
                <th className="py-1 font-medium">{t.check}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-mist-100">
              {files.map((f) => (
                <tr key={f.platform + f.file}>
                  <td className="py-1 pr-3 text-mist-700">
                    {platformLabel(f.platform, i18n)}
                  </td>
                  <td className="py-1 pr-3 text-mist-700">
                    {f.version}
                    {f.built && (
                      <span className="text-mist-500">
                        {" "}
                        · {t.built(date(f.built))}
                      </span>
                    )}
                  </td>
                  <td className="py-1 pr-3 text-mist-700 tabular-nums">
                    {bytes(f.size, i18n)}
                  </td>
                  <td
                    className="py-1 pr-3 font-mono text-mist-600"
                    title={f.sha256}
                  >
                    {f.sha256.slice(0, 16)}…
                  </td>
                  <td className="py-1">
                    {f.verified ? (
                      <Badge cls="bg-green-50 text-green-800">
                        {t.vendorChecksum}
                      </Badge>
                    ) : (
                      <Badge cls="bg-mist-100 text-mist-600">{t.pinned}</Badge>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {managed && !canEdit && (
        <p className="border-t border-mist-100 pt-3 text-xs text-mist-500">
          {t.adminOnly}
        </p>
      )}
      {managed && canEdit && (
        <div className="flex flex-col gap-2 border-t border-mist-100 pt-3">
          {tool.kind === "binary" && (
            <div className="flex flex-wrap gap-1.5">
              {platforms.map((p) => {
                const on = chosen.includes(p);
                return (
                  <button
                    key={p}
                    type="button"
                    onClick={() =>
                      setChosen(
                        on ? chosen.filter((x) => x !== p) : [...chosen, p],
                      )
                    }
                    className={`rounded-full border px-2 py-0.5 text-xs ${on ? "border-cta text-cta bg-white" : "border-mist-200 text-mist-400 hover:bg-mist-100"}`}
                  >
                    {platformLabel(p, i18n)}
                  </button>
                );
              })}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2">
            {tool.kind === "binary" && (
              <input
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                placeholder={t.latest}
                title={t.latestTip}
                className="w-36 rounded-md border border-mist-200 px-2 py-1 text-sm"
              />
            )}
            <button
              onClick={install}
              disabled={
                busy ||
                installing ||
                (tool.kind === "binary" && chosen.length === 0)
              }
              className="bg-cta hover:bg-cta-hover flex items-center gap-1.5 rounded-md px-3 py-1 text-sm font-medium text-white disabled:opacity-50"
            >
              <ArrowDownTrayIcon
                className={`size-4 ${installing ? "animate-bounce" : ""}`}
              />
              {installing ? t.downloading : files.length ? t.update : t.install}
            </button>
            <button
              onClick={() => setShowUpload(!showUpload)}
              className="flex items-center gap-1.5 rounded-md border border-mist-200 px-3 py-1 text-sm text-mist-700 hover:bg-mist-100"
            >
              <ArrowUpTrayIcon className="size-4" /> {t.uploadFile}
            </button>
            {files.length > 0 && (
              <button
                onClick={remove}
                disabled={installing}
                className="ml-auto flex items-center gap-1 rounded-md px-2 py-1 text-sm text-mist-500 hover:bg-red-50 hover:text-red-700 disabled:opacity-50"
                title={t.remove}
              >
                <TrashIcon className="size-4" />
              </button>
            )}
          </div>
          {showUpload && <UploadForm tool={tool} onDone={onChange} />}
        </div>
      )}
    </section>
  );
}
