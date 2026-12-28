// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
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
