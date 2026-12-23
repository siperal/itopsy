// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { DeviceSelect } from "@/components/DevicePicker";
import GraphPage, { Graph } from "@/components/GraphPage";
import { rich, useI18n } from "@/lib/i18n/client";
import { CheckBadgeIcon, ChevronDownIcon, ChevronRightIcon } from "@heroicons/react/24/outline";
import Link from "next/link";
import { useMemo, useState } from "react";

type Risk = "copyleft" | "weak-copyleft" | "unknown" | "permissive";

function classify(license: string): Risk {
  if (!license || license === "NOASSERTION" || license === "NONE") return "unknown";
  if (/\bLGPL|MPL|EPL|CDDL/i.test(license)) return "weak-copyleft";
  if (/\b(AGPL|GPL|SSPL|EUPL|OSL)\b/i.test(license)) return "copyleft";
  return "permissive";
}

const RISK_STYLE: Record<Risk, string> = {
  copyleft: "bg-red-100 text-red-700",
  "weak-copyleft": "bg-amber-100 text-amber-700",
  unknown: "bg-mist-200 text-mist-700",
  permissive: "bg-emerald-50 text-emerald-700",
};

function LicenseSummary({ graph }: { graph: Graph }) {
  const t = useI18n().t.compliance;
  const [open, setOpen] = useState(true);
  const rows = useMemo(() => {
    const m = new Map<string, { license: string; risk: Risk; packages: string[] }>();
    for (const n of graph.nodes) {
      if (n.kind !== "package") continue;
      const lic = n.licenseConcluded && n.licenseConcluded !== "NOASSERTION" ? n.licenseConcluded : n.licenseDeclared || "NOASSERTION";
      const r = m.get(lic) ?? { license: lic, risk: classify(lic), packages: [] };
      r.packages.push(`${n.name}@${n.version}`);
      m.set(lic, r);
    }
    const order: Risk[] = ["copyleft", "weak-copyleft", "unknown", "permissive"];
    return [...m.values()].sort((a, b) => order.indexOf(a.risk) - order.indexOf(b.risk) || b.packages.length - a.packages.length);
  }, [graph]);
  const total = rows.reduce((a, b) => a + b.packages.length, 0);
  if (!total) return null;

  return (
    <div className="shrink-0 border-b border-mist-200 bg-white">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-2 px-6 py-2 text-sm font-medium text-mist-700">
        {open ? <ChevronDownIcon className="size-4" /> : <ChevronRightIcon className="size-4" />}
        {t.summary(total, rows.length)}
      </button>
      {open && (
        <div className="max-h-56 overflow-y-auto px-6 pb-3">
          <table className="w-full text-left text-sm">
            <thead className="sticky top-0 bg-white text-xs text-mist-500 uppercase">
              <tr>
                <th className="py-1 font-medium">{t.license}</th>
                <th className="py-1 font-medium">{t.category}</th>
                <th className="py-1 text-right font-medium">{t.packages}</th>
                <th className="py-1 pl-4 font-medium">{t.examples}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.license} className="border-t border-mist-100 align-top">
                  <td className="py-1 font-mono text-xs break-all">{r.license}</td>
                  <td className="py-1">
                    <span className={`rounded px-1.5 py-0.5 text-xs ${RISK_STYLE[r.risk]}`}>{t.risks[r.risk]}</span>
                  </td>
                  <td className="py-1 text-right tabular-nums">{r.packages.length}</td>
                  <td className="max-w-md truncate py-1 pl-4 text-xs text-mist-500" title={r.packages.join(", ")}>
                    {r.packages.slice(0, 4).join(", ")}
                    {r.packages.length > 4 ? ", …" : ""}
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

export default function ComplianceView() {
  const { device } = useItopsyData();
  const t = useI18n().t.compliance;
  const id = device ? device.hostname || device.label : null;

  return (
    <GraphPage
      title={t.title}
      icon={CheckBadgeIcon}
      url={id ? `/api/compliance?id=${encodeURIComponent(id)}` : "/api/compliance"}
      layout="force"
      storageKey="compliance"
      defaultHidden={["file"]}
      actions={device ? <DeviceSelect /> : <span className="text-sm text-mist-500">{t.allDevices}</span>}
      empty={rich(t.empty, {
        link: (c) => (
          <Link href="/agents" className="text-cta underline">
            {c}
          </Link>
        ),
      })}
    >
      {(graph) => <LicenseSummary graph={graph} />}
    </GraphPage>
  );
}
