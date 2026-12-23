// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { BaseEdge } from "@/lib/graph";
import { mitigationHref } from "@/lib/findings";
import { useI18n } from "@/lib/i18n/client";
import { isWeakVersion, vulnerableIds } from "@/lib/issue";
import { ItopsyNode, reviveNode } from "@/lib/itopsy";
import { SEVERITY_COLOR, SerializedVulnNode } from "@/lib/nodes/vuln";
import { DeviceNode } from "@/lib/nodes/device";
import { VULNERABLE_COLOR } from "@/lib/nodes/shared";
import { formatObjectKV } from "@/lib/utils";
import {
  ArrowsPointingOutIcon,
  ClipboardDocumentIcon,
  CubeIcon,
  SparklesIcon,
  WrenchScrewdriverIcon,
  XMarkIcon,
} from "@heroicons/react/24/outline";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import VulnDetails from "./VulnDetails";

interface NodePanelProps {
  node: ItopsyNode | null;
  reset: () => void;
  /** Graph the node lives in, used for the connections list. */
  nodes?: ItopsyNode[];
  edges?: BaseEdge[];
  onFocus?: (id: number) => void;
  onExpand?: (node: ItopsyNode) => void;
}

// Flags that are a risk when true (AD / BloodHound semantics).
const RISKY_TRUE = new Set([
  "dontreqpreauth",
  "pwdneverexpires",
  "passwordnotreqd",
  "unconstraineddelegation",
  "unconstraintdelegation",
  "trustedtoauth",
  "hasspn",
  "kev",
  "stub",
]);
// "isaclprotected" false is the normal state (inheritance on), so it is not listed.
const RISKY_FALSE = new Set(["haslaps"]);
const TIME_KEYS = /^(whencreated|lastlogon|lastlogontimestamp|pwdlastset|created|bomTimestamp|importedAt|lastSeen|last_seen)$/i;
const HIDDEN_KEYS = new Set(["id", "kind", "label", "sublabel"]);
/** Already shown by VulnDetails. */
const VULN_KEYS = new Set(["vulnId", "severity", "cvss", "epss", "kev", "description", "urls"]);

function formatTime(v: unknown, { t, dateTime }: ReturnType<typeof useI18n>): string | null {
  if (typeof v === "number") {
    if (v <= 0) return t.panel.never;
    const ms = v > 1e12 ? v : v * 1000;
    return dateTime(ms);
  }
  if (typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v)) return dateTime(v);
  return null;
}

function isEmpty(v: unknown): boolean {
  return (
    v === null ||
    v === undefined ||
    v === "" ||
    v === "undefined" ||
    v === "null" ||
    (Array.isArray(v) && (v.length === 0 || v.every((x) => Array.isArray(x) ? x.length === 0 : isEmpty(x))))
  );
}

function Value({ k, v }: { k: string; v: unknown }) {
  const i18n = useI18n();
  const { t } = i18n;
  if (typeof v === "boolean" || v === "true" || v === "false") {
    const b = v === true || v === "true";
    const risky = (b && RISKY_TRUE.has(k.toLowerCase())) || (!b && RISKY_FALSE.has(k.toLowerCase()));
    return (
      <span
        className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${risky ? "bg-red-100 text-red-700" : b ? "bg-emerald-50 text-emerald-700" : "bg-mist-100 text-mist-600"}`}
      >
        {b ? t.panel.yes : t.panel.no}
      </span>
    );
  }
  // Security controls with a policy value: SMB signing (nmap), VEX status.
  if (typeof v === "string" && (k === "smb_signing" || k === "vexStatus")) {
    const good = v === "required" || v === "not_affected" || v === "fixed";
    return (
      <span className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${good ? "bg-emerald-50 text-emerald-700" : "bg-red-100 text-red-700"}`}>
        {v}
      </span>
    );
  }
  if (TIME_KEYS.test(k)) {
    const time = formatTime(v, i18n);
    if (time) return <span className="text-mist-800">{time}</span>;
  }
  if (Array.isArray(v)) {
    const flat = v.flat(2).filter((x) => !isEmpty(x));
    return (
      <div className="flex flex-wrap gap-1">
        {flat.slice(0, 30).map((x, i) => (
          <span key={i} className="rounded bg-mist-100 px-1.5 py-0.5 font-mono text-xs break-all text-mist-700">
            {typeof x === "object" ? JSON.stringify(x) : String(x)}
          </span>
        ))}
        {flat.length > 30 && <span className="text-xs text-mist-500">{t.common.more(flat.length - 30)}</span>}
      </div>
    );
  }
  if (typeof v === "object" && v !== null) {
    return <pre className="text-xs break-all whitespace-pre-wrap text-mist-700">{JSON.stringify(v, null, 1)}</pre>;
  }
  const s = String(v);
  if (/^https?:\/\//.test(s))
    return (
      <a href={s} target="_blank" rel="noreferrer" className="break-all text-cta hover:underline">
        {s}
      </a>
    );
  return <span className="break-all text-mist-800">{s}</span>;
}

export default function NodePanel({ node, reset, nodes, edges, onFocus, onExpand }: NodePanelProps) {
  const { askAi, setDevice } = useItopsyData();
  const { t } = useI18n();
  const router = useRouter();
  const [showEmpty, setShowEmpty] = useState(false);

  const color = useMemo(() => {
    if (!node) return "#888";
    return edges && vulnerableIds(edges).has(node.id) ? VULNERABLE_COLOR : reviveNode(node).getStyle().color;
  }, [node, edges]);

  const connections = useMemo(() => {
    if (!node || !nodes || !edges) return [];
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const out: { edge: string; dir: "out" | "in"; other: ItopsyNode; rel: BaseEdge }[] = [];
    for (const e of edges) {
      if (e.start === node.id && byId.has(e.end)) out.push({ edge: e.label ?? "", dir: "out", other: byId.get(e.end)!, rel: e });
      else if (e.end === node.id && byId.has(e.start)) out.push({ edge: e.label ?? "", dir: "in", other: byId.get(e.start)!, rel: e });
    }
    return out;
  }, [node, nodes, edges]);

  const vulns = connections.filter((c) => c.other.kind === "vuln").map((c) => c.other as SerializedVulnNode);

  const entries = useMemo(() => {
    if (!node) return [];
    const obj = node as unknown as Record<string, unknown>;
    const props = node.kind === "other" ? { labels: node.labels, ...node.properties } : obj;
    return Object.entries(props).filter(([k]) => !HIDDEN_KEYS.has(k) && !(node.kind === "vuln" && VULN_KEYS.has(k)));
  }, [node]);
  const filled = entries.filter(([, v]) => !isEmpty(v));
  const empty = entries.length - filled.length;

  const weak = node?.kind === "bomcomp" ? isWeakVersion(node.version) : null;

  return (
    <aside
      className={`absolute top-0 right-0 z-9 flex h-full w-96 max-w-full flex-col border-l border-mist-200 bg-white shadow-xl transition-transform duration-300 ease-in-out ${node ? "translate-x-0" : "translate-x-full"}`}
    >
      {node && (
        <>
          <div className="border-b border-mist-200 bg-mist-50 px-4 pt-3 pb-3">
            <div className="flex items-start gap-2">
              <span className="mt-1.5 size-3 shrink-0 rounded-full" style={{ backgroundColor: color }} />
              <div className="min-w-0 flex-1">
                <div className="text-lg leading-snug font-semibold break-all text-mist-800">{node.label || t.graph.unnamed}</div>
                {node.sublabel && node.sublabel !== "undefined" && (
                  <div className="text-sm break-all text-mist-500">{node.sublabel}</div>
                )}
                <div className="mt-1.5 flex flex-wrap gap-1">
                  <span className="rounded bg-mist-200 px-1.5 py-0.5 text-xs text-mist-700">{t.kinds[node.kind] ?? node.kind}</span>
                  {weak && <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-700">{t.panel.version(t.weakVersion[weak])}</span>}
                  {vulns.length > 0 && (
                    <span className="rounded bg-red-100 px-1.5 py-0.5 text-xs text-red-700">
                      {t.panel.vulns(vulns.length)}
                    </span>
                  )}
                </div>
              </div>
              <button onClick={reset} className="rounded p-1 text-mist-500 hover:bg-mist-200" title={t.common.close}>
                <XMarkIcon className="size-5" />
              </button>
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {onExpand && (
                <PanelButton icon={ArrowsPointingOutIcon} label={t.panel.expand} onClick={() => onExpand(node)} />
              )}
              <PanelButton
                icon={SparklesIcon}
                label={t.common.askAi}
                onClick={() =>
                  askAi(
                    node.kind === "vuln"
                      ? t.panel.askVuln(node.label)
                      : t.panel.askNode(t.kinds[node.kind] ?? node.kind, node.label),
                    node,
                  )
                }
              />
              {(node.kind === "bomcomp" || node.kind === "package") && vulns.length > 0 && (
                <PanelButton icon={WrenchScrewdriverIcon} label={t.panel.mitigation} onClick={() => router.push(mitigationHref(node))} />
              )}
              {node.kind === "device" && (
                <PanelButton
                  icon={CubeIcon}
                  label={t.panel.openSbom}
                  onClick={() => {
                    setDevice(node as unknown as DeviceNode);
                    router.push("/apps");
                  }}
                />
              )}
              <PanelButton
                icon={ClipboardDocumentIcon}
                label={t.panel.copy}
                onClick={() => navigator.clipboard?.writeText(JSON.stringify(node, null, 2))}
              />
            </div>
          </div>

          <div className="flex-1 overflow-y-auto">
            {node.kind === "vuln" && (
              <VulnDetails
                vuln={node}
                affected={connections.flatMap((c) => (c.other.kind === "bomcomp" || c.other.kind === "package" ? [{ comp: c.other, edge: c.rel }] : []))}
                onFocus={onFocus}
              />
            )}

            {vulns.length > 0 && (
              <section className="border-b border-mist-100 px-4 py-3">
                <h3 className="mb-2 text-xs font-semibold tracking-wide text-mist-500 uppercase">{t.common.vulnerabilities}</h3>
                <ul className="flex flex-col gap-1.5">
                  {vulns.map((v) => (
                    <li key={v.id}>
                      <button onClick={() => onFocus?.(v.id)} className="flex w-full items-center gap-2 text-left text-sm hover:underline">
                        <span className="w-16 shrink-0 rounded px-1 text-center text-xs text-white" style={{ backgroundColor: SEVERITY_COLOR[v.severity] }}>
                          {t.severity[v.severity]}
                        </span>
                        <span className="truncate text-mist-800">{v.label}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            {entries.length > 0 && (
              <section className="px-4 py-3">
                <h3 className="mb-2 text-xs font-semibold tracking-wide text-mist-500 uppercase">{t.panel.properties}</h3>
                <dl className="flex flex-col gap-2 text-sm">
                  {(showEmpty ? entries : filled).map(([k, v]) => (
                    <div key={k} className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-2">
                      <dt className="truncate text-mist-500" title={k}>
                        {formatObjectKV(k, t.props)}
                      </dt>
                      <dd className="min-w-0">{isEmpty(v) ? <span className="text-mist-400">—</span> : <Value k={k} v={v} />}</dd>
                    </div>
                  ))}
                </dl>
                {empty > 0 && (
                  <button onClick={() => setShowEmpty(!showEmpty)} className="mt-2 text-xs text-mist-500 underline">
                    {showEmpty ? t.panel.hideEmpty(empty) : t.panel.showEmpty(empty)}
                  </button>
                )}
              </section>
            )}

            {connections.length > 0 && (
              <section className="border-t border-mist-100 px-4 py-3">
                <h3 className="mb-2 text-xs font-semibold tracking-wide text-mist-500 uppercase">
                  {t.panel.connections(connections.length)}
                </h3>
                <ul className="flex flex-col gap-1 text-sm">
                  {connections.slice(0, 100).map((c, i) => (
                    <li key={i}>
                      <button onClick={() => onFocus?.(c.other.id)} className="flex w-full items-center gap-2 rounded px-1 py-0.5 text-left hover:bg-mist-50">
                        <span className="w-28 shrink-0 truncate font-mono text-xs text-mist-500" title={c.edge}>
                          {c.dir === "out" ? `${c.edge} →` : `← ${c.edge}`}
                        </span>
                        <span className="truncate text-mist-800">{c.other.label}</span>
                      </button>
                    </li>
                  ))}
                </ul>
                {connections.length > 100 && <p className="mt-1 text-xs text-mist-500">{t.common.more(connections.length - 100)}</p>}
              </section>
            )}
          </div>
        </>
      )}
    </aside>
  );
}

function PanelButton({
  icon: Icon,
  label,
  onClick,
}: {
  icon: React.ComponentType<React.ComponentProps<"svg">>;
  label: string;
  onClick: () => void;
}) {
  return (
    <button
      onClick={onClick}
      className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2 py-1 text-xs font-medium text-mist-700 hover:bg-mist-100"
    >
      <Icon className="size-4" />
      {label}
    </button>
  );
}
