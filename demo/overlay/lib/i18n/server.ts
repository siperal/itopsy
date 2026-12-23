// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// "Server" code runs in the visitor's browser here; pages are built in English
// and rendered in the visitor's language once loaded (client.tsx).
import { messages, type Messages } from "./index";
import { LANG_COOKIE, pickLang, type Lang } from "./lang";

export async function serverLang(): Promise<Lang> {
  return browserLang();
}

export function browserLang(): Lang {
  if (typeof document === "undefined") return "en";
  const cookie = document.cookie.split("; ").find((c) => c.startsWith(`${LANG_COOKIE}=`));
  return pickLang(cookie?.slice(LANG_COOKIE.length + 1), navigator.languages.join(","));
}

export async function serverMessages(): Promise<Messages> {
  return messages(await serverLang());
}
