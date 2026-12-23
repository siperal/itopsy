// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { rich, useI18n } from "@/lib/i18n/client";
import type { Failure } from "@/lib/useFetch";
import { ArrowPathIcon, SignalSlashIcon } from "@heroicons/react/24/outline";

/** True if an API error means "no hub", as opposed to a failed request. */
export function isHubMissing(failure: Failure): boolean {
  return (
    failure.code === "hub_not_configured" || failure.code === "hub_unreachable"
  );
}

/**
 * Shown where hub data would be. Not a red error: a demo or a fresh install
 * without a hub is a normal state, and the user needs to know what to do.
 */
export default function HubNotice({
  failure,
  onRetry,
  text,
}: {
  failure: Failure;
  onRetry?: () => void;
  /** What the hub is for and how to connect it, for the current page. */
  text: string;
}) {
  const { t } = useI18n();
  const unreachable = failure.code === "hub_unreachable";
  const tags = {
    code: (c: string) => <code className="text-xs">{c}</code>,
  };
  return (
    <div className="flex flex-col items-start gap-2 rounded-lg border border-mist-200 bg-mist-50 p-4 text-sm text-mist-700">
      <div className="flex items-center gap-2 font-medium text-mist-800">
        <SignalSlashIcon className="size-5 text-mist-500" />
        {unreachable ? t.hub.notResponding : t.hub.notConnected}
      </div>
      <p className="break-words">
        {rich(unreachable ? t.hub.tried(failure.detail ?? "") : text, tags)}
      </p>
      {onRetry && (
        <button
          onClick={onRetry}
          className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1 text-mist-700 hover:bg-mist-100"
        >
          <ArrowPathIcon className="size-4" /> {t.hub.checkAgain}
        </button>
      )}
    </div>
  );
}
