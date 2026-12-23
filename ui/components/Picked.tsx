// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { ComputerDesktopIcon } from "@heroicons/react/24/outline";
import { useI18n } from "@/lib/i18n/client";
import PickedItem from "./PickedItem";

// The device whose applications / licenses are being inspected.
export default function Picked() {
  const { device, setDevice } = useItopsyData();
  const { t } = useI18n();
  if (device === null) return null;

  return (
    <div className="mt-4 flex flex-col border-t border-t-mist-700 pt-2 pb-2">
      <div className="px-4 pb-1 text-[11px] font-medium tracking-wider text-mist-300 uppercase">{t.sidebar.activeDevice}</div>
      <PickedItem group={t.common.device} obj={device} value={device.label} icon={ComputerDesktopIcon} onClick={() => setDevice(null)} />
    </div>
  );
}
