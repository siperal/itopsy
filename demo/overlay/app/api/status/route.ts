// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { NextResponse } from "next/server";
import type { AppStatus } from "@/app/context";
import { demoTexts } from "@/demo/texts";
import { messages } from "@/lib/i18n";
import { serverLang } from "@/lib/i18n/server";

export async function GET() {
  const lang = await serverLang();
  const { api } = messages(lang);
  const body: AppStatus = {
    source: "mock",
    graph: { ok: true, detail: api.demoDataset },
    hub: { ok: true, detail: api.hubOk(0) },
    ai: { ok: false, detail: demoTexts(lang).noModel },
  };
  return NextResponse.json(body);
}
