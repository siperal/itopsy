// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useCallback, useEffect, useState } from "react";
import { useI18n } from "./i18n/client";
import { failureText } from "./utils";
import { signInAgain } from "./useMe";

/** What the API says about a failure besides its message, e.g. "hub_unreachable". */
export interface Failure {
  code?: string;
  detail?: string;
}

/** GET JSON with loading / error state; `url = null` skips the request. */
export function useFetch<T>(url: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState<boolean>(url !== null);
  const [error, setError] = useState<string | undefined>(undefined);
  const [failure, setFailure] = useState<Failure>({});
  const { t } = useI18n();
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (url === null) {
      setLoading(false);
      return;
    }
    const ctrl = new AbortController();
    setLoading(true);
    setError(undefined);
    setFailure({});
    fetch(url, { signal: ctrl.signal, cache: "no-store" })
      .then(async (res) => {
        if (res.status === 401) signInAgain(); // session ended
        const body = await res.json().catch(() => ({}));
        if (!res.ok) setFailure({ code: body?.code, detail: body?.detail });
        if (!res.ok) throw new Error(body?.error ?? `${res.status} ${res.statusText}`);
        return body as T;
      })
      .then((d) => setData(d))
      .catch((err: unknown) => {
        if (ctrl.signal.aborted) return;
        setError(failureText(err, t));
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [url, tick, t]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  return { data, setData, loading, error, failure, reload };
}
