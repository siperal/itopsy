// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Texts that only the demo shows.
import type { Lang } from "@/lib/i18n/lang";

const en = {
  readOnly: "This is a read-only demo: changes are not saved.",
  noModel: "The public demo runs without a language model",
  answer:
    "The public demo runs without a language model, so this is not a generated answer. In your own installation, a model on your hardware answers from the graph. These are the most severe findings it would work with:",
};

const TEXTS: Record<Lang, typeof en> = {
  en,
  tr: {
    readOnly: "Bu demo salt okunurdur: değişiklikler kaydedilmez.",
    noModel: "Herkese açık demo, dil modeli olmadan çalışır",
    answer:
      "Herkese açık demo dil modeli olmadan çalışır; bu nedenle bu, üretilmiş bir yanıt değildir. Kendi kurulumunuzda, donanımınızdaki bir model graftan yararlanarak yanıt verir. Yararlanacağı en ciddi bulgular şunlardır:",
  },
};

export const demoTexts = (lang: Lang) => TEXTS[lang];
