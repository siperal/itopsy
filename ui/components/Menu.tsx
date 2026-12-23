// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import {
  BugAntIcon,
  ChartPieIcon,
  ClockIcon,
  CheckBadgeIcon,
  CloudArrowUpIcon,
  CommandLineIcon,
  CubeIcon,
  PuzzlePieceIcon,
  ServerStackIcon,
  UsersIcon,
  WrenchScrewdriverIcon,
} from "@heroicons/react/24/outline";
import Link from "next/link";
import { useI18n } from "@/lib/i18n/client";
import type { Messages } from "@/lib/i18n";

interface MenuProps {
  pathname: string;
}

type Label = keyof Messages["menu"];

const SECTIONS: { title?: Label; items: { href: string; label: Label; icon: React.ComponentType<React.ComponentProps<"svg">> }[] }[] = [
  {
    items: [
      { href: "/insights", label: "insights", icon: ChartPieIcon },
      { href: "/mitigations", label: "mitigations", icon: BugAntIcon },
      { href: "/changes", label: "changes", icon: ClockIcon },
    ],
  },
  {
    title: "attackSurface",
    items: [
      { href: "/infra", label: "infra", icon: ServerStackIcon },
      { href: "/identity", label: "identity", icon: UsersIcon },
      { href: "/apps", label: "apps", icon: CubeIcon },
      { href: "/compliance", label: "compliance", icon: CheckBadgeIcon },
    ],
  },
  {
    title: "data",
    items: [
      { href: "/agents", label: "agents", icon: CloudArrowUpIcon },
      { href: "/tools", label: "tools", icon: WrenchScrewdriverIcon },
      { href: "/integrations", label: "integrations", icon: PuzzlePieceIcon },
      { href: "/mcp", label: "mcp", icon: CommandLineIcon },
    ],
  },
];

export default function Menu({ pathname }: MenuProps) {
  const t = useI18n().t.menu;
  return (
    <nav className="flex flex-col gap-4">
      {SECTIONS.map((s, i) => (
        <div key={i} className="flex flex-col gap-1">
          {s.title && <div className="px-4 pb-1 text-[11px] font-medium tracking-wider text-mist-300 uppercase">{t[s.title]}</div>}
          {s.items.map(({ href, label, icon: Icon }) => {
            const active = pathname === href;
            return (
              <Link
                key={href}
                href={href}
                aria-current={active ? "page" : undefined}
                className={`ml-2 flex items-center gap-2 rounded-l-xl px-2 py-2 ${active ? "cursor-default bg-mist-200 text-mist-800" : "text-mist-100 hover:bg-mist-700"}`}
              >
                <Icon className="size-6" />
                <span className="font-light">{t[label]}</span>
              </Link>
            );
          })}
        </div>
      ))}
    </nav>
  );
}
