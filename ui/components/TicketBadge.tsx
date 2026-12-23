// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useI18n } from "@/lib/i18n/client";
import { STATE_STYLE, type Ticket } from "@/lib/tickets";
import { TicketIcon } from "@heroicons/react/24/outline";

/** A ticket's key (linked to the tracker) and its verification state. */
export default function TicketBadge({ ticket }: { ticket: Ticket }) {
  const t = useI18n().t.ticketing;
  return (
    <span className="inline-flex items-center gap-1 text-xs">
      <TicketIcon className="size-3.5 text-mist-500" />
      <a href={ticket.url} target="_blank" rel="noreferrer noopener" className="font-mono text-cta hover:underline">
        {ticket.key}
      </a>
      <span title={t.stateTips[ticket.state]} className={`rounded px-1.5 py-0.5 font-medium ${STATE_STYLE[ticket.state]}`}>
        {t.states[ticket.state]}
      </span>
      {ticket.auto && <span className="text-mist-400">{t.autoBadge}</span>}
    </span>
  );
}
