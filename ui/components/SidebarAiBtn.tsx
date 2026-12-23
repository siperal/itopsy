// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { Dispatch, SetStateAction } from "react";
import { useI18n } from "@/lib/i18n/client";
import { CpuChipIcon } from "@heroicons/react/24/outline";

interface SidebarAiBtnProps {
  isOpen: boolean;
  setIsOpen: Dispatch<SetStateAction<boolean>>;
}

export default function SidebarAiBtn({ isOpen, setIsOpen }: SidebarAiBtnProps) {
  const { t } = useI18n();
  return (
    <div
      className="group flex cursor-pointer flex-col items-center justify-center gap-1 pb-1.5"
      onClick={() => setIsOpen(!isOpen)}
    >
      <span className="font-display font-bold tracking-widest text-mist-500 group-hover:text-mist-600">
        {t.sidebar.ai}
      </span>
      <button className="cursor-pointer">
        <CpuChipIcon className="size-10 text-mist-500 group-hover:text-mist-600" />
      </button>
    </div>
  );
}
