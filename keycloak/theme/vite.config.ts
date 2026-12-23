// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { keycloakify } from "keycloakify/vite-plugin";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    keycloakify({
      themeName: "itopsy",
      accountThemeImplementation: "none",
      // One JAR, for Keycloak 26 (the version in compose.yml).
      keycloakVersionTargets: {
        "22-to-25": false,
        "all-other-versions": "itopsy-keycloak-theme.jar",
      },
    }),
  ],
});
