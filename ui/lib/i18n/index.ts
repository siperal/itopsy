// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { en, type Messages } from "./en";
import type { Lang } from "./lang";
import { tr } from "./tr";

export type { Messages };

const MESSAGES: Record<Lang, Messages> = { en, tr };

export function messages(lang: Lang): Messages {
  return MESSAGES[lang];
}
