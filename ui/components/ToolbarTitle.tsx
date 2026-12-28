// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
"use client";

interface ToolbarTitleProps {
  text: string;
  isSidebarOpen: boolean;
}

export default function ToolbarTitle({
  text,
  isSidebarOpen,
}: ToolbarTitleProps) {
  return (
    <div
      className="font-display mt-3 w-full border-t border-t-mist-300 pt-3 text-center text-xs font-extralight text-mist-500"
      hidden={!isSidebarOpen}
    >
      {text}
    </div>
  );
}
