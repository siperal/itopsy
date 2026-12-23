// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// The hub of the demo: answers the hub API (collector/internal/hub/server.go)
// with sample data and refuses every change.
import { demoTexts } from "@/demo/texts";
import * as sample from "@/demo/hub-data";
import { browserLang } from "./i18n/server";

export const HUB_URL = "demo";

export function hubConfigured() {
  return true;
}

const GET: Record<string, (q: URLSearchParams) => unknown> = {
  agents: () => ({ agents: sample.agents() }),
  jobs: () => ({ jobs: sample.jobs() }),
  tools: () => sample.tools(),
  tokens: () => ({ tokens: sample.tokens() }),
  integrations: () => sample.integrations(),
  connectors: () => ({ connectors: sample.connectors() }),
  tickets: async () => ({ tickets: await sample.tickets() }),
  "findings/snapshots": async () => ({ snapshots: await sample.snapshotList() }),
  "findings/diff": (q) => sample.diff(q.get("from"), q.get("to")),
  "report/status": () => sample.reportStatus(),
};

export async function hubFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const url = new URL(path, "http://hub");
  const name = url.pathname.replace("/api/v1/", "");
  if ((init.method ?? "GET") !== "GET") {
    // The UI sends the current findings before it creates a ticket.
    if (name === "findings/snapshot") return Response.json({});
    return Response.json({ error: demoTexts(browserLang()).readOnly }, { status: 403 });
  }
  if (name === "report/preview") {
    return new Response(await sample.reportHtml(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
  }
  if (!Object.hasOwn(GET, name)) return Response.json({ error: "not found" }, { status: 404 });
  return Response.json(await GET[name](url.searchParams));
}
