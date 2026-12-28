// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
// Demo build: static files only. Redirects and headers are the web server's
// job (demo/server/apache.conf).
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "export",
  turbopack: {
    root: import.meta.dirname,
    // Only the live branches of the API routes use the driver.
    resolveAlias: { "neo4j-driver": "./demo/no-neo4j.ts" },
  },
};

export default nextConfig;
