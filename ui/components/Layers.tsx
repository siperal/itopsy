// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { useI18n } from "@/lib/i18n/client";
import LayersBtn from "./LayersBtn";
import ToolbarTitle from "./ToolbarTitle";
import {
  CheckBadgeIcon,
  CubeIcon,
  KeyIcon,
  ServerStackIcon,
} from "@heroicons/react/24/outline";
import { usePathname, useRouter } from "next/navigation";

interface LayersProps {
  horizontal?: boolean;
}

export default function Layers({ horizontal = false }: LayersProps) {
  const { isSidebarOpen, device } = useItopsyData();
  const { t } = useI18n();
  const router = useRouter();
  const pathname = usePathname();

  const handleClick = (l: number) => {
    switch (l) {
      case 1:
        router.push("/infra");
        break;
      case 2:
        router.push("/identity");
        break;
      case 3:
        router.push("/apps");
        break;
      case 4:
        router.push("/compliance");
        break;
    }
  };

  return (
    <div
      className={`flex ${horizontal ? "flex-row-reverse" : "flex-col"} items-center gap-3`}
    >
      {!horizontal && (
        <ToolbarTitle text={t.sidebar.layers} isSidebarOpen={isSidebarOpen} />
      )}

      <LayersBtn
        isSidebarOpen={isSidebarOpen}
        layer={4}
        icon={CheckBadgeIcon}
        active={pathname === "/compliance"}
        label={t.compliance.title}
        btnBg="bg-mist-500"
        btnBgHover="hover:bg-mist-600"
        btnHighlight="bg-cta"
        onClick={() => handleClick(4)}
        disabled={false}
        big={horizontal}
      />

      <LayersBtn
        isSidebarOpen={isSidebarOpen}
        layer={3}
        icon={CubeIcon}
        active={pathname === "/apps"}
        label={t.apps.title}
        btnBg="bg-mist-500"
        btnBgHover="hover:bg-mist-600"
        btnHighlight="bg-cta"
        onClick={() => handleClick(3)}
        disabled={false}
        big={horizontal}
      />

      <LayersBtn
        isSidebarOpen={isSidebarOpen}
        layer={2}
        icon={KeyIcon}
        active={pathname === "/identity"}
        label={t.identity.title}
        btnBg="bg-mist-500"
        btnBgHover="hover:bg-mist-600"
        btnHighlight="bg-cta"
        onClick={() => handleClick(2)}
        disabled={false}
        big={horizontal}
      />

      <LayersBtn
        isSidebarOpen={isSidebarOpen}
        layer={1}
        icon={ServerStackIcon}
        active={pathname === "/infra"}
        label={t.infra.title}
        btnBg="bg-mist-500"
        btnBgHover="hover:bg-mist-600"
        btnHighlight="bg-cta"
        onClick={() => handleClick(1)}
        disabled={false}
        big={horizontal}
      />
    </div>
  );
}
