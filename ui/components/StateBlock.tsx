// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { ExclamationTriangleIcon, InboxIcon } from "@heroicons/react/24/outline";
import { useI18n } from "@/lib/i18n/client";
import { ReactNode } from "react";
import LoadingSpinner from "./LoadingSpinner";

/** Loading / error / empty placeholder for a page's content area. */
export default function StateBlock({
  loading,
  error,
  empty,
  onRetry,
}: {
  loading?: boolean;
  error?: string;
  empty?: ReactNode;
  onRetry?: () => void;
}) {
  const { t } = useI18n();
  if (loading) {
    return (
      <div className="flex flex-1 items-center justify-center p-12">
        <LoadingSpinner />
      </div>
    );
  }
  if (error) {
    return (
      <div className="flex flex-1 items-center justify-center p-12">
        <div className="max-w-lg rounded-lg border border-red-200 bg-red-50 p-5 text-sm text-red-800">
          <div className="mb-1 flex items-center gap-2 font-semibold">
            <ExclamationTriangleIcon className="size-5" /> {t.common.loadError}
          </div>
          <p className="break-words">{error}</p>
          {onRetry && (
            <button onClick={onRetry} className="mt-3 rounded-md bg-red-700 px-3 py-1 text-white hover:bg-red-800">
              {t.common.retry}
            </button>
          )}
        </div>
      </div>
    );
  }
  if (empty) {
    return (
      <div className="flex flex-1 items-center justify-center p-12">
        <div className="max-w-lg text-center text-sm text-mist-600">
          <InboxIcon className="mx-auto mb-2 size-10 text-mist-400" />
          {empty}
        </div>
      </div>
    );
  }
  return null;
}
