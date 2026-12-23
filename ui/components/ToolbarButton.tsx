// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

export interface ToolbarButtonProp {
  icon: React.ComponentType<React.ComponentProps<"svg">>;
  label: string;
  color?: string;
  disabled?: boolean;
  active?: boolean;
  onClick?: () => void;
}

export default function ToolbarButton({
  icon: Icon,
  label,
  onClick,
  color = "text-mist-600",
  disabled = false,
  active = false,
}: ToolbarButtonProp) {
  return (
    <div
      className={`group flex cursor-default flex-row items-center gap-1.5`}
      onClick={() => !disabled && onClick && onClick()}
    >
      <div className="relative inline-block">
        <button
          className={`font-display flex h-8 w-8 items-center justify-center rounded-sm ${active ? "bg-white" : "bg-mist-200"} border border-mist-300 text-xs font-black transition duration-300 ${disabled ? "" : "hover:bg-mist-50"} focus:outline-none ${active ? color : "text-mist-500"} ${disabled ? "" : ""}`}
        >
          <Icon
            className={`size-5 ${disabled ? "" : "group-hover:size-6"} ${color} ${disabled ? "text-mist-400" : ""}`}
            aria-hidden="true"
          />
        </button>

        <div className="pointer-events-none absolute left-full z-9 ml-6 hidden -translate-y-full rounded-sm bg-mist-200 px-3 py-1.5 text-sm font-light whitespace-nowrap text-mist-700 opacity-0 shadow-sm transition-all duration-200 group-hover:block group-hover:opacity-100">
          {label}
        </div>
      </div>
    </div>
  );
}
