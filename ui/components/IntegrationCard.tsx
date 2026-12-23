// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useI18n } from "@/lib/i18n/client";

export type IntegrationStatus = "agent" | "import" | "planned";

const BADGE_STYLE: Record<IntegrationStatus, string> = {
  agent: "bg-green-100 text-green-800",
  import: "bg-blue-100 text-blue-800",
  planned: "bg-mist-100 text-mist-600",
};

interface IntegrationCardProps {
  title: string;
  description: string;
  /** Category icon. Product logos are deliberately not used. */
  icon: React.ComponentType<React.ComponentProps<"svg">>;
  status?: IntegrationStatus;
  /** Optional detail, e.g. which formats are accepted. */
  detail?: string;
}

export default function IntegrationCard({
  title,
  description,
  icon: Icon,
  status = "planned",
  detail,
}: IntegrationCardProps) {
  const active = status !== "planned";
  const b = useI18n().t.integrations.badges[status];
  return (
    <div className="flex w-full flex-row gap-4 rounded-xl border border-mist-200 bg-white px-4 py-3 shadow-sm">
      <div
        aria-hidden
        className={`flex size-12 shrink-0 items-center justify-center rounded-lg ${active ? "bg-mist-100 text-mist-700" : "bg-mist-50 text-mist-400"}`}
      >
        <Icon className="size-6" />
      </div>
      <div className="flex min-w-0 flex-1 flex-col gap-1.5">
        <div className="flex items-center gap-2">
          <span
            className={`text-lg font-medium ${active ? "text-mist-800" : "text-mist-500"}`}
          >
            {title}
          </span>
          <span
            title={b.tip}
            className={`ml-auto shrink-0 rounded px-1.5 py-0.5 text-xs font-medium whitespace-nowrap ${BADGE_STYLE[status]}`}
          >
            {b.text}
          </span>
        </div>
        <p className={`text-sm ${active ? "text-mist-700" : "text-mist-500"}`}>
          {description}
        </p>
        {detail && <p className="text-xs text-mist-500">{detail}</p>}
      </div>
    </div>
  );
}
