// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useEffect, useState } from "react";
import type { Me } from "@/app/api/auth/me/route";

let cached: Promise<Me | null> | undefined;

function load(): Promise<Me | null> {
  if (!cached) {
    cached = fetch("/api/auth/me", { cache: "no-store" })
      .then(async (res) => {
        if (res.status === 401) {
          signInAgain();
          return null;
        }
        return res.ok ? ((await res.json()) as Me) : null;
      })
      .catch(() => null);
  }
  return cached;
}

/** The signed-in user (null while loading or if unknown). */
export function useMe(): Me | null {
  const [me, setMe] = useState<Me | null>(null);
  useEffect(() => {
    let live = true;
    load().then((m) => live && setMe(m));
    return () => {
      live = false;
    };
  }, []);
  return me;
}

export function isAdmin(me: Me | null): boolean {
  return !!me?.roles.includes("admin");
}

/** The session ended (expired, or signed out elsewhere): go through sign-in again. */
export function signInAgain() {
  if (typeof window === "undefined") return;
  const here = window.location.pathname + window.location.search;
  window.location.assign(
    `/api/auth/login?returnTo=${encodeURIComponent(here)}`,
  );
}
