// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { cookies, headers } from "next/headers";
import { messages, type Messages } from "./index";
import { LANG_COOKIE, pickLang, type Lang } from "./lang";

/** Language of the current request (route handlers and server components). */
export async function serverLang(): Promise<Lang> {
  const [jar, head] = await Promise.all([cookies(), headers()]);
  return pickLang(jar.get(LANG_COOKIE)?.value, head.get("accept-language"));
}

export async function serverMessages(): Promise<Messages> {
  return messages(await serverLang());
}
