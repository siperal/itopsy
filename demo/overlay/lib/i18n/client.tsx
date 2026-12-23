// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

// The app's own provider (client.base.tsx), with the language picked in the
// browser. It wraps the whole app, so the demo's API is installed here too.
import { useEffect, useSyncExternalStore, type ComponentProps } from "react";
import { installDemoApi } from "@/demo/router";
import { I18nProvider as BaseProvider } from "./client.base";
import type { Lang } from "./lang";
import { browserLang } from "./server";

export { rich, switchLang, useI18n } from "./client.base";

installDemoApi();

const never = () => () => {};

export function I18nProvider({ children }: ComponentProps<typeof BaseProvider>) {
  const lang = useSyncExternalStore<Lang | null>(never, browserLang, () => null);
  useEffect(() => {
    if (lang) document.documentElement.lang = lang;
  }, [lang]);
  return lang && <BaseProvider lang={lang}>{children}</BaseProvider>;
}
