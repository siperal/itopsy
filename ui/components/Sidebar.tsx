// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import SidebarToggleBtn from "./SidebarToggleBtn";
import SidebarAiBtn from "./SidebarAiBtn";
import Brand from "./Brand";
import Menu from "./Menu";
import User from "./User";
import Picked from "./Picked";
import { ReactNode } from "react";
import { usePathname } from "next/navigation";
import Layers from "./Layers";
import StatusDots from "./StatusDots";
import { rich, useI18n } from "@/lib/i18n/client";

interface SidebarProps {
  children?: ReactNode;
}

// Easy configuration helper for sidebar sizing
export const SIDEBAR_CONFIG = {
  width: "w-64",
  widthBig: "w-68",
  shrink: "-translate-x-[calc(100%-48px)]",
  expand: "-ml-52",
  space: "w-52",
};

export default function Sidebar({ children }: SidebarProps) {
  const pathname = usePathname();
  const { t } = useI18n();
  const {
    isSidebarOpen,
    setIsSidebarOpen,
    isAiPanelOpen,
    setIsAiPanelOpen,
    status,
  } = useItopsyData();

  return (
    <aside
      className={`top-0 left-0 z-1 flex h-screen shrink-0 transform bg-mist-700 text-white transition-transform duration-300 ease-in-out ${isSidebarOpen ? "translate-x-0" : SIDEBAR_CONFIG.shrink} ${isSidebarOpen ? SIDEBAR_CONFIG.widthBig : SIDEBAR_CONFIG.width}`}
    >
      <div
        className={`${SIDEBAR_CONFIG.space} flex shrink-0 flex-col justify-between`}
      >
        <div className="mt-3 flex-1 overflow-y-auto">
          <Menu pathname={pathname} />
        </div>

        {status?.source === "mock" && (
          <div
            className="mx-3 my-3 rounded-md bg-mist-800 px-3 py-2 text-xs wrap-break-word text-amber-200"
            title={t.sidebar.demoTip}
          >
            {rich(t.sidebar.demo, {
              b: (c) => <span className="font-semibold">{c}</span>,
            })}
          </div>
        )}

        <Picked />
        <StatusDots />

        <div className="flex flex-row items-center justify-between gap-3 bg-mist-800 px-2 py-1 pb-2.5">
          <Brand />
          <User />
        </div>
      </div>

      <div className="flex w-16 flex-col items-center border-l border-l-mist-200 bg-mist-200 pt-1.5">
        <div className="mt-2">
          <SidebarToggleBtn
            isSidebarOpen={isSidebarOpen}
            toggleSidebar={() => setIsSidebarOpen(!isSidebarOpen)}
          />
        </div>
        <div className="flex h-64 w-full flex-1 flex-col justify-start gap-2">
          <Layers />
          {children ? children : <></>}
        </div>
        <div className="">
          <SidebarAiBtn isOpen={isAiPanelOpen} setIsOpen={setIsAiPanelOpen} />
        </div>
      </div>
    </aside>
  );
}
