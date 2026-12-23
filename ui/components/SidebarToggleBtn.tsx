// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { ChevronLeftIcon, ChevronRightIcon } from "@heroicons/react/24/outline";

export interface SidebarBtnProps {
  isSidebarOpen: boolean;
  toggleSidebar: () => void;
}

export default function SidebarToggleBtn({
  isSidebarOpen,
  toggleSidebar,
}: SidebarBtnProps) {
  return (
    <button
      className={`rounded bg-mist-500 p-2 text-white shadow-md transition-transform duration-300 hover:bg-mist-600 focus:outline-none ${isSidebarOpen ? "" : "mb-3"}`}
      onClick={toggleSidebar}
    >
      {isSidebarOpen && <ChevronLeftIcon className="size-4" />}
      {!isSidebarOpen && <ChevronRightIcon className="size-4" />}
    </button>
  );
}
