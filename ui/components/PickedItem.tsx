// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

interface PickedItemProps {
  group: string;
  obj: unknown | null;
  value: string | null;
  icon: React.ComponentType<React.ComponentProps<"svg">>;
  onClick: (() => void) | undefined;
}

export default function PickedItem({
  group,
  obj,
  value,
  icon: Icon,
  onClick,
}: PickedItemProps) {
  return (
    <div
      className={`flex flex-col gap-1 p-2 ${onClick !== undefined ? "hover:bg-mist-700" : ""}`}
      hidden={obj === undefined}
      onDoubleClick={onClick && onClick}
    >
      <div className="flex flex-row flex-nowrap items-center gap-3">
        <div>
          <Icon className="size-5" />
        </div>
        <div className="flex flex-1 flex-col gap-0">
          <div className="text-xs font-extralight tracking-tight text-mist-300">
            {group}
          </div>
          {obj !== undefined && (
            <div className="relative inline-block">
              <div className="w-38 text-sm wrap-anywhere">
                {value ? value : ""}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
