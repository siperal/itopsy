// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
"use client";

import { useItopsyData } from "@/app/context";
import { SIDEBAR_CONFIG } from "./Sidebar";
import { ReactNode } from "react";

interface ContainerProps {
  children: ReactNode;
}

export default function Container({ children }: ContainerProps) {
  const { isSidebarOpen } = useItopsyData();

  return (
    <div
      className={`flex w-full min-w-0 flex-col transition-all duration-300 ease-in-out ${isSidebarOpen ? "ml-0" : SIDEBAR_CONFIG.expand}`}
    >
      <div className="relative flex h-dvh w-full flex-col overflow-x-hidden overflow-y-auto">
        {children}
      </div>
    </div>
  );
}
