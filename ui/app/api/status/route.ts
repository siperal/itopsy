// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextResponse } from "next/server";
import { dataSource, driver } from "@/lib/db";
import { hubConfigured, hubFetch } from "@/lib/hub";
import { serverMessages } from "@/lib/i18n/server";
import { LLM, hasModel, modelsRequest } from "@/lib/llm";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

/** `code` tells the UI why a check failed, whatever the language of `detail`. */
type Check = { ok: boolean; detail: string; code?: "not_running" };

class NotRunning extends Error {}

async function check(fn: () => Promise<string>): Promise<Check> {
  try {
    return { ok: true, detail: await fn() };
  } catch (err) {
    return {
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
      ...(err instanceof NotRunning && { code: "not_running" as const }),
    };
  }
}

export async function GET() {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  const source = dataSource();
  const { api: t } = await serverMessages();
  const [graph, hub, ai] = await Promise.all([
    source === "mock"
      ? Promise.resolve({ ok: true, detail: t.demoDataset })
      : check(async () => {
          const info = await driver().getServerInfo();
          return `${info.agent ?? "memgraph"} @ ${info.address}`;
        }),
    hubConfigured()
      ? check(async () => {
          const res = await hubFetch("/healthz", { signal: AbortSignal.timeout(3000) });
          const j = await res.json();
          if (j.status !== "ok") throw new Error(t.hubDegraded(j.status, j.graphdb));
          return t.hubOk(j.queued);
        })
      : Promise.resolve({ ok: false, detail: t.notConfigured }),
    check(async () => {
      const { url, headers } = modelsRequest(LLM);
      const res = await fetch(url, { headers, signal: AbortSignal.timeout(3000), cache: "no-store" }).catch(() => {
        throw new NotRunning(t.notRunning);
      });
      if (!res.ok) throw new Error(t.modelServer(res.status));
      if (!hasModel(LLM, await res.json()))
        throw new Error(LLM.api === "openai" ? t.notServed(LLM.model) : t.notPulled(LLM.model));
      return LLM.model;
    }),
  ]);
  return NextResponse.json({ source, graph, hub, ai: { ...ai, api: LLM.api } });
}
