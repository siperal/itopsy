// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { useI18n } from "@/lib/i18n/client";
import { isWeakVersion } from "@/lib/issue";
import { ItopsyNode } from "@/lib/itopsy";
import { SEVERITY_COLOR, Severity } from "@/lib/nodes/vuln";
import { useMemo } from "react";
import ToolbarTitle from "./ToolbarTitle";

interface IssuesPeakProps {
  nodes: ItopsyNode[] | null | undefined;
}

// Compact risk counters for the graph currently on screen.
export default function IssuesPeak({ nodes }: IssuesPeakProps) {
  const { isSidebarOpen } = useItopsyData();
  const { t } = useI18n();

  const items = useMemo(() => {
    if (!nodes) return [];
    const sev: Partial<Record<Severity, number>> = {};
    let weak = 0;
    for (const n of nodes) {
      if (n.kind === "vuln") sev[n.severity] = (sev[n.severity] ?? 0) + 1;
      if (n.kind === "bomcomp" && !n.stub && isWeakVersion(n.version)) weak++;
    }
    const out: { label: string; count: number; color: string; title: string }[] = [];
    (["Critical", "High", "Medium", "Low"] as const).forEach((s) => {
      if (sev[s]) out.push({ label: t.sidebar.sevShort[s], count: sev[s]!, color: SEVERITY_COLOR[s], title: t.sidebar.sevVulns(t.severity[s]) });
    });
    if (weak)
      out.push({
        label: "0.x",
        count: weak,
        color: "#4a5872",
        title: t.sidebar.weakVersions,
      });
    return out;
  }, [nodes, t]);

  if (!items.length) return null;

  return (
    <div className="flex flex-col items-center gap-1">
      <ToolbarTitle text={t.sidebar.risk} isSidebarOpen={isSidebarOpen} />
      <div className="flex w-full flex-col items-center gap-2">
        {items.map((i) => (
          <div key={i.label} className="flex flex-col items-center gap-0.5" title={i.title}>
            <div className="font-display text-[10px] tracking-tight text-mist-500">{i.label}</div>
            <div
              className="font-display flex h-8 min-w-8 items-center justify-center rounded-full px-1 text-sm font-semibold text-white"
              style={{ backgroundColor: i.color }}
            >
              {i.count > 999 ? `${Math.round(i.count / 1000)}k` : i.count}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
