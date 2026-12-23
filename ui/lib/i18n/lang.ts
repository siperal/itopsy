// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * Languages of the UI and how one is chosen: the user's own choice (cookie),
 * then the browser's preferences, then English. No imports, so the proxy, the
 * route handlers and the browser can all use it.
 */

export const LANGS = ["en", "tr"] as const;
export type Lang = (typeof LANGS)[number];

export const LANG_COOKIE = "itopsy_lang";
/** Each language in its own name, for the switcher. */
export const LANG_NAME: Record<Lang, string> = { en: "English", tr: "Türkçe" };

export function isLang(v: unknown): v is Lang {
  return LANGS.includes(v as Lang);
}

export function pickLang(
  cookie: string | null | undefined,
  acceptLanguage: string | null | undefined,
): Lang {
  if (isLang(cookie)) return cookie;
  let best: Lang = "en";
  let bestQ = 0;
  for (const part of (acceptLanguage ?? "").split(",")) {
    const [tag, ...params] = part.trim().toLowerCase().split(";");
    const lang = tag.split("-")[0];
    const q = params.map((p) => /^\s*q=([\d.]+)/.exec(p)?.[1]).find(Boolean);
    const weight = q === undefined ? 1 : Number(q);
    if (isLang(lang) && weight > bestQ) [best, bestQ] = [lang, weight];
  }
  return best;
}

/**
 * Lower-cases text for searching. Turkish has two letters i (İ/i and I/ı) that
 * toLowerCase() keeps apart or splits in two, so "istanbul" would not find
 * "İSTANBUL". All of them are searched as "i".
 */
export function fold(s: string): string {
  return s.replace(/[İIı]/g, "i").toLowerCase();
}
