// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextRequest, NextResponse } from "next/server";
import { requireRole } from "@/lib/auth/guard";
import { messages } from "@/lib/i18n";
import { localizeHub } from "@/lib/i18n/hub";
import { serverLang } from "@/lib/i18n/server";
import { hubConfigured, hubFetch, HUB_URL } from "@/lib/hub";

export const dynamic = "force-dynamic";

type Method = "GET" | "POST" | "DELETE";

// Narrow proxy: only these hub endpoints are reachable from the browser, and
// the admin token never leaves the server.
const TOOL = "[a-z0-9-]{1,32}";
const ALLOWED: Record<Method, RegExp[]> = {
  GET: [/^agents$/, /^jobs$/, /^tools$/],
  POST: [
    /^import$/,
    new RegExp(`^tools/${TOOL}/install$`),
    new RegExp(`^tools/${TOOL}/upload$`),
  ],
  DELETE: [new RegExp(`^tools/${TOOL}$`)],
};
const IMPORT_TYPES = new Set([
  "bundle",
  "nmap",
  "cyclonedx",
  "spdx",
  "grype",
  "vex",
  "ad",
  "azurehound",
  "aws",
  "azure",
  "gcp",
  "opengraph",
]);
// Query parameters forwarded per endpoint, with the values they may take.
const SAFE = /^[A-Za-z0-9._:/+-]{1,200}$/;
const QUERY: { path: RegExp; keys: string[] }[] = [
  { path: /^import$/, keys: ["type", "device"] },
  {
    path: /^tools\/[^/]+\/upload$/,
    keys: ["platform", "version", "sha256", "filename"],
  },
];

/** `code` and `detail` let the Agents and Tools pages explain what to do. */
function unavailable(
  code: "hub_not_configured" | "hub_unreachable",
  error: string,
  detail?: string,
) {
  return NextResponse.json({ error, code, detail }, { status: 503 });
}

async function proxy(request: NextRequest, path: string[], method: Method) {
  const lang = await serverLang();
  const { api: t } = messages(lang);
  const name = path.join("/");
  if (!ALLOWED[method].some((re) => re.test(name)))
    return NextResponse.json({ error: t.notFound }, { status: 404 });
  if (!hubConfigured())
    return unavailable("hub_not_configured", t.hubNotConfigured);

  const q = new URLSearchParams();
  for (const rule of QUERY) {
    if (!rule.path.test(name)) continue;
    for (const k of rule.keys) {
      const v = request.nextUrl.searchParams.get(k)?.trim();
      if (!v) continue;
      if (k === "device" ? v.length > 128 : !SAFE.test(v))
        return NextResponse.json({ error: t.invalid(k) }, { status: 400 });
      q.set(k, v);
    }
  }
  if (name === "import" && !IMPORT_TYPES.has(q.get("type") ?? ""))
    return NextResponse.json({ error: t.unknownImport }, { status: 400 });

  const upload =
    method === "POST" && (name === "import" || name.endsWith("/upload"));
  const init: RequestInit & { duplex?: "half" } = {
    method,
    signal: AbortSignal.timeout(upload ? 60 * 60_000 : 30_000),
  };
  if (upload) {
    // Stream the file: tool archives and the vulnerability database are large.
    init.body = request.body;
    init.duplex = "half";
    init.headers = { "Content-Type": "application/octet-stream" };
  } else if (method === "POST") {
    init.body = await request.text();
    init.headers = { "Content-Type": "application/json" };
  }
  try {
    const res = await hubFetch(`/api/v1/${name}${q.size ? `?${q}` : ""}`, init);
    const body = localizeHub(lang, await res.text());
    return new NextResponse(body, {
      status: res.status,
      headers: { "Content-Type": "application/json" },
    });
  } catch (err) {
    const detail = `${HUB_URL}: ${err instanceof Error ? err.message : String(err)}`;
    return unavailable("hub_unreachable", t.hubUnreachable(detail), detail);
  }
}

type Ctx = { params: Promise<{ path: string[] }> };

export async function GET(request: NextRequest, ctx: Ctx) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  return proxy(request, (await ctx.params).path, "GET");
}

// Changes (imports, tool management) need the admin role. Uploads bypass
// proxy.ts (see its matcher), so the guard gets the request to repeat its checks.
export async function POST(request: NextRequest, ctx: Ctx) {
  const denied = await requireRole("admin", request);
  if (denied) return denied;
  return proxy(request, (await ctx.params).path, "POST");
}

export async function DELETE(request: NextRequest, ctx: Ctx) {
  const denied = await requireRole("admin", request);
  if (denied) return denied;
  return proxy(request, (await ctx.params).path, "DELETE");
}
