// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { en, type Messages } from "./en";
import type { Lang } from "./lang";
import { tr } from "./tr";

export type { Messages };

const MESSAGES: Record<Lang, Messages> = { en, tr };

export function messages(lang: Lang): Messages {
  return MESSAGES[lang];
}
