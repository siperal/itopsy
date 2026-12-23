// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "same-origin" },
        ],
      },
    ];
  },
  async redirects() {
    return [
      {
        source: "/",
        destination: "/insights",
        permanent: false, // true for 301 permanent redirect, false for 307 temporary
      },
    ];
  },
  async rewrites() {
    // Protected-resource metadata of the MCP endpoint (RFC 9728), both at the
    // root and at the path-specific location MCP clients try first.
    return [
      { source: "/.well-known/oauth-protected-resource", destination: "/api/mcp-metadata" },
      { source: "/.well-known/oauth-protected-resource/api/mcp", destination: "/api/mcp-metadata" },
    ];
  },
  output: "standalone",
};

export default nextConfig;
