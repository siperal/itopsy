// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { rich, useI18n } from "@/lib/i18n/client";
import { ItopsyNode } from "@/lib/itopsy";
import { DeviceNode } from "@/lib/nodes/device";
import { useFetch } from "@/lib/useFetch";
import { ComputerDesktopIcon } from "@heroicons/react/24/outline";
import Link from "next/link";
import { useEffect } from "react";
import StateBlock from "./StateBlock";

type DevicesPayload = { nodes: ItopsyNode[] };

function devicesOf(d: DevicesPayload | null): DeviceNode[] {
  return (d?.nodes ?? []).filter((n) => n.kind === "device") as unknown as DeviceNode[];
}

/** Full-page grid shown when no device is picked yet. */
export function DeviceGrid() {
  const { t } = useI18n();
  const { setDevice } = useItopsyData();
  const { data, loading, error, reload } = useFetch<DevicesPayload>("/api/device");
  const devices = devicesOf(data);
  // Nothing to choose between: open the only device directly.
  const only = devices.length === 1 ? devices[0] : null;
  useEffect(() => {
    if (only) setDevice(only);
  }, [only, setDevice]);

  if (loading || error || !devices.length)
    return (
      <StateBlock
        loading={loading}
        error={error}
        onRetry={reload}
        empty={rich(t.devices.none, {
          link: (c) => (
            <Link href="/agents" className="text-cta underline">
              {c}
            </Link>
          ),
        })}
      />
    );

  return (
    <div className="p-6">
      <p className="mb-4 text-sm text-mist-600">{t.devices.pick}</p>
      <div className="grid grid-cols-[repeat(auto-fill,minmax(16rem,1fr))] gap-4">
        {devices.map((d) => (
          <button
            key={d.id}
            onClick={() => setDevice(d)}
            className="flex flex-col items-start gap-1 rounded-lg border border-mist-200 bg-white p-4 text-left shadow-sm transition hover:border-mist-400 hover:shadow"
          >
            <div className="flex items-center gap-2">
              <ComputerDesktopIcon className="size-6 text-mist-500" />
              <span className="font-semibold break-all text-mist-800">{d.label}</span>
            </div>
            <span className="text-sm text-mist-600">{[d.platform, d.os].filter(Boolean).join(" · ") || t.devices.unknownOs}</span>
            {d.kernel && <span className="text-xs text-mist-500">{t.devices.kernel(d.kernel)}</span>}
          </button>
        ))}
      </div>
    </div>
  );
}

/** Compact selector for the page header. */
export function DeviceSelect() {
  const { t } = useI18n();
  const { device, setDevice } = useItopsyData();
  const { data } = useFetch<DevicesPayload>("/api/device");
  const devices = devicesOf(data);
  if (!device) return null;
  return (
    <label className="flex items-center gap-2 text-sm text-mist-600">
      {t.common.device}
      <select
        value={device.hostname || device.label}
        onChange={(e) => {
          if (e.target.value === "") return setDevice(null);
          const d = devices.find((x) => (x.hostname || x.label) === e.target.value);
          if (d) setDevice(d);
        }}
        className="rounded-md border border-mist-200 bg-white px-2 py-1.5 text-mist-800"
      >
        {!devices.some((x) => (x.hostname || x.label) === (device.hostname || device.label)) && (
          <option value={device.hostname || device.label}>{device.label}</option>
        )}
        {devices.map((d) => (
          <option key={d.id} value={d.hostname || d.label}>
            {d.label}
          </option>
        ))}
        <option value="">{t.devices.all}</option>
      </select>
    </label>
  );
}
