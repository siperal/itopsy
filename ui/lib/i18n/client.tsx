// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { createContext, Fragment, ReactNode, useContext, useMemo } from "react";
import { formatter } from "./format";
import { messages, type Messages } from "./index";
import { LANG_COOKIE, type Lang } from "./lang";

type I18n = { lang: Lang; t: Messages } & ReturnType<typeof formatter>;

const I18nContext = createContext<I18n | undefined>(undefined);

export function I18nProvider({
  lang,
  children,
}: {
  lang: Lang;
  children: ReactNode;
}) {
  const value = useMemo(
    () => ({ lang, t: messages(lang), ...formatter(lang) }),
    [lang],
  );
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

/** Messages (`t`) and number / date formats in the user's language. */
export function useI18n(): I18n {
  const context = useContext(I18nContext);
  if (!context) throw new Error("useI18n must be used within an I18nProvider");
  return context;
}

/**
 * Remembers the language and reloads: findings, errors and tool descriptions
 * come translated from the server, so everything on screen has to be refetched.
 */
export function switchLang(lang: Lang) {
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${LANG_COOKIE}=${lang}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  window.location.reload();
}

type Tag = (content: string) => ReactNode;

const DEFAULT_TAGS: Record<string, Tag> = {
  b: (c) => <b>{c}</b>,
  code: (c) => <code>{c}</code>,
};

/**
 * Renders a message with simple, non-nested markup such as
 * "Install it on the <link>Tools</link> page", so that each language decides
 * where in the sentence a link or a command goes.
 */
export function rich(text: string, tags: Record<string, Tag> = {}): ReactNode {
  const all = { ...DEFAULT_TAGS, ...tags };
  return text.split(/(<(\w+)>.*?<\/\2>)/g).map((part, i) => {
    // split() returns: text, whole tag, tag name, text, ...
    if (i % 3 === 2) return null;
    const m = i % 3 === 1 ? /^<(\w+)>(.*)<\/\1>$/.exec(part) : null;
    const tag = m && Object.hasOwn(all, m[1]) ? all[m[1]] : undefined;
    return <Fragment key={i}>{tag ? tag(m![2]) : part}</Fragment>;
  });
}
