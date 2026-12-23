// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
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
