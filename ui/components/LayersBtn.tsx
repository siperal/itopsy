// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

export interface LayersBtnProps {
  isSidebarOpen: boolean;
  layer: number;
  icon: React.ComponentType<React.ComponentProps<"svg">>;
  active: boolean;
  label: string;
  btnBg: string;
  btnBgHover: string;
  btnHighlight: string;
  onClick: (layer: number) => void;
  disabled: boolean;
  big?: boolean;
}

export default function LayersBtn({
  isSidebarOpen,
  layer,
  icon: Icon,
  active,
  label,
  btnBg,
  btnBgHover,
  btnHighlight,
  onClick,
  disabled,
  big = false,
}: LayersBtnProps) {
  return (
    <div className="flex w-full justify-center">
      <div
        className={`group flex cursor-default items-center ${big ? "flex-col gap-2" : "flex-row gap-1.5"} ${!disabled ? "cursor-pointer" : ""}`}
        onClick={() => {
          if (disabled) return;
          onClick(layer);
        }}
      >
        <div
          className={`font-display w-2 text-xs text-mist-500 group-hover:font-bold ${disabled ? "text-mist-400!" : ""} ${active ? "font-black" : ""}`}
          hidden={!isSidebarOpen}
        >
          {layer}
        </div>
        <div className="relative inline-block">
          <button
            className={`font-display flex h-8 w-8 items-center justify-center rounded-sm text-xs font-black shadow-md transition duration-300 focus:outline-none ${disabled ? "text-mist-400" : "text-mist-50"} ${active ? "" : btnBg} ${active && !disabled ? btnHighlight : btnBgHover} ${disabled ? "bg-mist-200!" : ""} ${big ? "h-18! w-18!" : ""} ${!disabled ? "cursor-pointer" : ""}`}
          >
            <Icon
              className={`${big ? "size-8 group-hover:size-10" : ""} ${active ? "size-6" : !disabled ? "size-5 group-hover:size-6" : "size-4"}`}
              aria-hidden="true"
            />
          </button>

          {!big && (
            <div
              className={`absolute left-full z-9 ml-4 hidden -translate-y-full rounded-sm bg-mist-200 px-3 py-1.5 text-sm font-light whitespace-nowrap text-mist-700 opacity-0 shadow-sm transition duration-300 group-hover:block group-hover:opacity-100`}
            >
              {label}
            </div>
          )}

          {big && (
            <div
              className={`absolute top-full left-1/2 z-9 mt-2 hidden w-max -translate-x-1/2 rounded-sm bg-mist-200 px-3 py-1.5 text-sm font-light whitespace-nowrap text-mist-700 opacity-0 shadow-sm transition-all duration-300 group-hover:block group-hover:opacity-100`}
            >
              {label}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
