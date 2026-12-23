// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// No model in the demo: say so, and show what the assistant would work with.
import { demoTexts } from "@/demo/texts";
import { loadDataset } from "@/lib/dataset";
import { computeFindings } from "@/lib/findings";
import { messages } from "@/lib/i18n";
import { serverLang } from "@/lib/i18n/server";

export async function POST() {
  const lang = await serverLang();
  const { severity } = messages(lang);
  const top = computeFindings(await loadDataset(), lang).slice(0, 5);
  const list = top.map((f) => `- **${severity[f.severity]}** ${f.title}: ${f.summary}`).join("\n");
  return new Response(`${demoTexts(lang).answer}\n\n${list}`, { headers: { "Content-Type": "text/plain; charset=utf-8" } });
}
