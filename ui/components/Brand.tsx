// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { rich, useI18n } from "@/lib/i18n/client";
import { ShieldCheckIcon } from "@heroicons/react/24/solid";
import Link from "next/link";

export default function Brand() {
  const { t } = useI18n();
  return (
    <div className="cursor-default">
      <div className="flex flex-row items-center gap-3">
        <ShieldCheckIcon className="size-6 text-mist-200 drop-shadow-md" />
        <div className="flex flex-col gap-0 leading-0">
          <span className="font-display text-lg leading-6 font-bold tracking-widest text-mist-200">
            <a href="https://www.itopsy.com" target="_blank">
              ITOPSY
            </a>
          </span>
          <span className="font-display text-xs leading-2 text-mist-400">
            {rich(t.sidebar.by, {
              link: (c) => (
                <a
                  href="https://www.siperal.com"
                  target="_blank"
                  className="hover:underline"
                >
                  {c}
                </a>
              ),
            })}
          </span>
          <Link
            href="/legal"
            className="font-display mt-1.5 text-xs leading-3 text-mist-400 hover:underline"
          >
            {t.sidebar.legal}
          </Link>
        </div>
      </div>
    </div>
  );
}
