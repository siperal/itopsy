// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { Lang } from "./lang";

/** Turkish formats for the Turkish UI; for English, the user's own variant (en-GB, en-US...). */
function localeOf(lang: Lang): string {
  if (lang === "tr") return "tr-TR";
  const own =
    typeof navigator === "undefined"
      ? undefined
      : navigator.languages?.find((l) => /^en\b/i.test(l));
  return own ?? "en-US";
}

export function formatter(lang: Lang) {
  const locale = localeOf(lang);
  const dec = (n: number, digits: number) =>
    n.toLocaleString(locale, {
      minimumFractionDigits: digits,
      maximumFractionDigits: digits,
      useGrouping: false,
    });
  return {
    num: (n: number) => n.toLocaleString(locale),
    /** Fixed number of decimals: 1.5 in English, 1,5 in Turkish. */
    dec,
    percent: (ratio: number, digits: number) =>
      ratio.toLocaleString(locale, {
        style: "percent",
        minimumFractionDigits: digits,
        maximumFractionDigits: digits,
      }),
    dateTime: (d: string | number | Date) => new Date(d).toLocaleString(locale),
    date: (d: string | number | Date) => new Date(d).toLocaleDateString(locale),
    upper: (s: string) => s.toLocaleUpperCase(locale),
  };
}
