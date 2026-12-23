// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { useI18n } from "@/lib/i18n/client";
import Link from "next/link";

// Health of the backend services, shown at the bottom of the sidebar.
export default function StatusDots() {
  const { status } = useItopsyData();
  const t = useI18n().t.sidebar;
  if (!status) return null;
  const items = [
    { name: status.source === "mock" ? t.demoData : t.graphDb, s: status.graph },
    { name: t.hub, s: status.hub },
    { name: t.aiModel, s: status.ai },
  ];
  return (
    <Link href="/agents" className="flex flex-col gap-1 px-4 py-2 text-xs text-mist-200 hover:bg-mist-700">
      {items.map((i) => (
        <div key={i.name} className="flex items-center gap-2" title={i.s.detail}>
          <span className={`size-2 rounded-full ${i.s.ok ? "bg-emerald-400" : "bg-red-400"}`} />
          <span className="flex-1">{i.name}</span>
          <span className="max-w-24 truncate text-mist-300">{i.s.ok ? t.online : t.offline}</span>
        </div>
      ))}
    </Link>
  );
}
