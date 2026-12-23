// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { createGetKcContextMock } from "keycloakify/login/KcContext";
import { kcEnvDefaults, themeNames } from "../kc.gen";
import type { KcContext } from "./KcContext";

const { getKcContextMock } = createGetKcContextMock({
  kcContextExtension: {
    themeName: themeNames[0],
    properties: { ...kcEnvDefaults },
  },
  kcContextExtensionPerPage: {},
  overrides: {},
  overridesPerPage: {},
});

/** Sample data for the dev preview, set up like the realm in config/keycloak. */
export function mockContext(
  pageId: KcContext["pageId"],
  lang: "en" | "tr",
  error: string | null,
): KcContext {
  const href = (l: string) => {
    const query = new URLSearchParams(location.search);
    query.set("lang", l);
    return `?${query}`;
  };
  return getKcContextMock({
    pageId,
    overrides: {
      locale: {
        currentLanguageTag: lang,
        supported: [
          { languageTag: "en", label: "English", url: href("en") },
          { languageTag: "tr", label: "Türkçe", url: href("tr") },
        ],
      },
      realm: {
        name: "itopsy",
        displayName: "Itopsy",
        rememberMe: false,
        resetPasswordAllowed: false,
        registrationAllowed: false,
      },
      social: { displayInfo: false, providers: [] },
      ...(error && { message: { type: "error", summary: error } }),
    } as object,
  }) as KcContext;
}
