// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { ReactNode } from "react";

interface PageEntryProps {
  title: string;
  icon: React.ComponentType<React.ComponentProps<"svg">>;
  subtitle?: ReactNode;
  /** Right-aligned header actions (buttons, selectors). */
  actions?: ReactNode;
  /** Optional second row under the title (e.g. analysis chips). */
  children?: ReactNode;
}

export default function PageEntry({ title, icon: Icon, subtitle, actions, children }: PageEntryProps) {
  return (
    <header className="shrink-0 border-b border-mist-200 bg-mist-50">
      <div className="flex flex-wrap items-center gap-4 px-6 py-3">
        <Icon className="size-8 shrink-0 text-mist-600" />
        <div className="min-w-0 flex-1">
          <h1 className="font-display text-2xl font-semibold text-mist-700">{title}</h1>
          {subtitle && <div className="text-sm text-mist-500">{subtitle}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children && <div className="px-6 pb-3">{children}</div>}
    </header>
  );
}
