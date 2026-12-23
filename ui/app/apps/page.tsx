// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { DeviceGrid, DeviceSelect } from "@/components/DevicePicker";
import GraphPage, { Graph, GraphSelection } from "@/components/GraphPage";
import { fixText } from "@/components/VulnDetails";
import { BaseEdge } from "@/lib/graph";
import { SerializedBomCompNode } from "@/lib/nodes/bom-comp";
import { SEVERITY_COLOR, SerializedVulnNode } from "@/lib/nodes/vuln";
import { rich, useI18n } from "@/lib/i18n/client";
import { mitigationHref, SEVERITY_ORDER } from "@/lib/findings";
import { ChevronDownIcon, ChevronRightIcon, CubeIcon } from "@heroicons/react/24/outline";
import Link from "next/link";
import { useMemo, useState } from "react";

function VulnSummary({ graph, selection }: { graph: Graph; selection: GraphSelection }) {
  const { t: all } = useI18n();
  const t = all.apps;
  const [open, setOpen] = useState(true);
  const rows = useMemo(() => {
    const byId = new Map(graph.nodes.map((n) => [n.id, n]));
    const out: { comp: SerializedBomCompNode; vuln: SerializedVulnNode; edge: BaseEdge }[] = [];
    for (const e of graph.edges) {
      if (e.label !== "HAS_VULNERABILITY") continue;
      const c = byId.get(e.start);
      const v = byId.get(e.end);
      if (c?.kind === "bomcomp" && v?.kind === "vuln") out.push({ comp: c, vuln: v, edge: e });
    }
    return out.sort(
      (a, b) => SEVERITY_ORDER.indexOf(a.vuln.severity) - SEVERITY_ORDER.indexOf(b.vuln.severity) || b.vuln.cvss - a.vuln.cvss,
    );
  }, [graph]);

  if (!rows.length)
    return (
      <div className="border-b border-mist-200 bg-emerald-50 px-6 py-2 text-sm text-emerald-800">
        {rich(t.clean)}
      </div>
    );

  return (
    <div className="shrink-0 border-b border-mist-200 bg-white">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-6 py-2 text-sm font-medium text-mist-700">
        {open ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
        {t.matches(rows.length)}
        <Link href="/mitigations" className="ml-auto font-normal text-cta hover:underline">
          {t.plan}
        </Link>
      </button>
      {open && (
        <div className="max-h-56 overflow-auto px-6 pb-3">
          <table className="w-full min-w-[44rem] text-left text-sm">
            <thead className="sticky top-0 bg-white text-xs text-mist-500 uppercase">
              <tr>
                <th className="py-1 font-medium">{t.severity}</th>
                <th className="py-1 font-medium">{t.vulnerability}</th>
                <th className="py-1 font-medium">{t.component}</th>
                <th className="py-1 font-medium">{t.version}</th>
                <th className="py-1 font-medium whitespace-nowrap">{t.fixedIn}</th>
                <th className="py-1 text-right font-medium">CVSS</th>
                <th className="py-1">
                  <span className="sr-only">{t.mitigation}</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr
                  key={r.edge.id}
                  onClick={() => selection.focus(r.vuln.id)}
                  className={`cursor-pointer border-t border-mist-100 ${r.vuln.id === selection.selectedId ? "bg-tint" : "hover:bg-mist-50"}`}
                >
                  <td className="py-1 pr-3 whitespace-nowrap">
                    <span className="rounded px-1.5 py-0.5 text-xs text-white" style={{ backgroundColor: SEVERITY_COLOR[r.vuln.severity] }}>
                      {all.severity[r.vuln.severity]}
                    </span>
                    {r.vuln.kev && <span className="ml-1 rounded bg-red-800 px-1 text-xs text-white">KEV</span>}
                  </td>
                  <td className="py-1 pr-2 font-mono text-xs whitespace-nowrap">
                    {/* The row handles the click; the button makes it reachable by keyboard. */}
                    <button className="text-cta hover:underline" title={t.showDetails}>
                      {r.vuln.label}
                    </button>
                  </td>
                  <td className="w-full max-w-0 truncate py-1 pr-2" title={r.comp.name || r.comp.label}>
                    {r.comp.name || r.comp.label}
                  </td>
                  <td className="max-w-32 truncate py-1 pr-2 font-mono text-xs" title={r.comp.version}>
                    {r.comp.version}
                  </td>
                  <td
                    className={`max-w-32 truncate py-1 pr-2 text-xs ${r.edge.fixedIn ? "font-mono text-emerald-700" : "text-mist-500"}`}
                    title={fixText(r.edge, all)}
                  >
                    {fixText(r.edge, all)}
                  </td>
                  <td className="py-1 text-right tabular-nums">{r.vuln.cvss ? r.vuln.cvss.toFixed(1) : "–"}</td>
                  <td className="py-1 pl-3 text-right whitespace-nowrap">
                    <Link href={mitigationHref(r.comp)} onClick={(e) => e.stopPropagation()} className="text-xs text-cta hover:underline">
                      {t.mitigationLink}
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default function AppsView() {
  const { device } = useItopsyData();
  const { t } = useI18n();
  const id = device ? device.hostname || device.label : null;

  return (
    <GraphPage
      title={t.apps.title}
      icon={CubeIcon}
      url={id ? `/api/bom?id=${encodeURIComponent(id)}` : null}
      layout="hierarchical-lr"
      storageKey="apps"
      actions={<DeviceSelect />}
      placeholder={device ? undefined : <DeviceGrid />}
      empty={rich(t.apps.empty, {
        device: () => <b>{device?.label}</b>,
        link: (c) => (
          <Link href="/agents" className="text-cta underline">
            {c}
          </Link>
        ),
      })}
    >
      {(graph, selection) => <VulnSummary graph={graph} selection={selection} />}
    </GraphPage>
  );
}
