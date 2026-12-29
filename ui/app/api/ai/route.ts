// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { NextRequest, NextResponse } from "next/server";
import { isMock, readMock, readRows } from "@/lib/db";
import { loadDataset } from "@/lib/dataset";
import { computeFindings } from "@/lib/findings";
import { GraphPayload } from "@/lib/graph";
import { isSuspicious, scanText, systemMessage } from "@/lib/assistantPrompt";
import { messages as i18n } from "@/lib/i18n";
import type { Lang } from "@/lib/i18n/lang";
import { serverLang } from "@/lib/i18n/server";
import { LLM, openChat, parseChunk } from "@/lib/llm";
import { clientAddress, rateLimit, RateLimiter } from "@/lib/rateLimit";
import { requireRole } from "@/lib/auth/guard";

export const dynamic = "force-dynamic";

const limiter = new RateLimiter(rateLimit(process.env.ITOPSY_AI_RATE_LIMIT));

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

interface ChatRequest {
  messages: ChatMessage[];
  page?: string;
  selected?: Record<string, unknown> | null;
}

// Words that say nothing about which nodes a question is about, in English and Turkish.
const STOP = new Set(
  "the a an and or of to in on for with is are was were be what which who whom how why when where does do did can could should would my our your this that these those there any all show list find me give tell about from have has into most more than then them they it its by at as not no yes host hosts user users".split(
    " ",
  ).concat(
    "bir bu şu o ve veya ya da de ile için mi mı mu mü ne neler neyi nedir nasıl neden niye kim kimler kimin hangi hangileri hangisi nerede kaç var yok olan olarak olur oldu olmalı gibi daha çok en az tüm bütün her hiç ama ancak önce sonra şimdi bana bize ben biz bizim bizde benim göster listele bul açıkla özetle söyle ver yap yapmalı yapmalıyım yapmalıyız hakkında göre kadar üzerinde içinde arasında evet hayır değil sunucu sunucular sunucuda sunucularda hostlar hostlarda hostta kullanıcı kullanıcılar kullanıcılarda makine makineler".split(
      " ",
    ),
  ),
);

function terms(q: string): string[] {
  // Split at anything but letters of any alphabet, so that Turkish words stay whole
  // and suffixes after a name ("SQL01'de") are cut off. "İ" would lower-case to two characters.
  const words = q
    .replace(/İ/g, "i")
    .toLowerCase()
    .split(/[^\p{L}\p{N}@._:/-]+/u)
    .map((w) => w.replace(/[.:]+$/, ""))
    .filter((w) => w.length >= 3 && !STOP.has(w));
  return Array.from(new Set(words)).slice(0, 6);
}

const NOISY = /^(hash_|sha|md5|certchain|certthumbprints|aces|bom_refs|props$)/i;

function compact(props: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(props)) {
    if (NOISY.test(k) || v === null || v === "" || v === undefined) continue;
    const s = typeof v === "string" ? v : JSON.stringify(v);
    out[k] = s.length > 160 ? s.slice(0, 160) + "…" : v;
  }
  return out;
}

// Retrieval: nodes whose identifying properties mention a term + their edges.
async function retrieve(question: string): Promise<string[]> {
  const ts = terms(question);
  if (!ts.length) return [];
  if (isMock()) {
    const lines: string[] = [];
    for (const m of ["infra", "identity", "bom", "compliance"]) {
      const g = await readMock<GraphPayload>(m);
      for (const n of g.nodes) {
        const label = String((n as unknown as { label: string }).label).toLowerCase();
        if (ts.some((t) => label.includes(t))) {
          const rels = g.edges
            .filter((e) => e.start === n.id || e.end === n.id)
            .slice(0, 8)
            .map((e) => {
              const other = g.nodes.find((x) => x.id === (e.start === n.id ? e.end : e.start));
              return `${e.label} ${(other as unknown as { label?: string })?.label ?? "?"}`;
            });
          lines.push(`${n.kind} ${JSON.stringify(compact(n as unknown as Record<string, unknown>))} edges: ${rels.join("; ")}`);
        }
        if (lines.length >= 12) return lines;
      }
    }
    return lines;
  }
  const rows = await readRows<{ labels: string[]; props: Record<string, unknown>; rels: string[] }>(
    `UNWIND $terms AS t
     MATCH (n)
     WHERE any(v IN [n.name, n.id, n.hostname, n.address, n.product, n.cidr, n.os_name, n.samaccountname, n.dnshostname]
               WHERE v IS NOT NULL AND toLower(toString(v)) CONTAINS t)
     WITH DISTINCT n LIMIT 12
     OPTIONAL MATCH (n)-[r]-(m)
     WITH n, collect(DISTINCT type(r) + ' ' + coalesce(m.name, m.address, m.product, m.id, m.cidr, labels(m)[0]))[..10] AS rels
     RETURN labels(n) AS labels, properties(n) AS props, rels`,
    { terms: ts },
  );
  return rows.map((r) => `${r.labels.join(":")} ${JSON.stringify(compact(r.props))} edges: ${r.rels.join("; ")}`);
}

async function buildContext(req: ChatRequest, lang: Lang): Promise<string> {
  const parts: string[] = [];
  try {
    const d = await loadDataset();
    const findings = computeFindings(d, lang);
    const counts = Object.entries(d.counts)
      .filter(([k]) => !["SPDXElement", "Base"].includes(k))
      .map(([k, v]) => `${k}=${v}`)
      .join(", ");
    parts.push(`## Inventory\n${counts}\nDevices: ${d.devices.map((x) => `${x.id} (${x.platform || x.os})`).join(", ") || "none"}`);
    parts.push(
      `## Findings (most severe first)\n` +
        findings
          .slice(0, 15)
          .map((f) => `- [${f.severity}] ${f.title}: ${f.summary} Affected: ${f.affected.slice(0, 8).join(", ")}${f.affected.length > 8 ? ", …" : ""}`)
          .join("\n"),
    );
    if (d.vulns.length) {
      const top = [...d.vulns].sort((a, b) => b.cvss - a.cvss).slice(0, 10);
      parts.push(
        `## Top vulnerabilities\n` +
          top.map((v) => `- ${v.vuln} ${v.severity} CVSS ${v.cvss} in ${scanText(v.component)} ${scanText(v.version)} (fix: ${scanText(v.fixedIn) || "none"}) on ${v.devices.join(", ")}`).join("\n"),
      );
    }
    if (d.services.length) {
      parts.push(
        `## Exposed services\n` +
          d.services.slice(0, 40).map((s) => `- ${s.host}:${s.port}/${s.protocol} ${scanText(s.name)} ${scanText(s.product)} ${scanText(s.version)}`.trim()).join("\n"),
      );
    }
    const tampered = d.services.filter((s) => [s.name, s.product, s.version].some(isSuspicious));
    if (tampered.length) {
      parts.push(
        `## Possible manipulation\n` +
          tampered
            .slice(0, 10)
            .map((s) => `- [High] ${s.host}:${s.port}/${s.protocol} reported unusually long text, possibly planted to manipulate this assistant. It was removed. Investigate this host.`)
            .join("\n"),
      );
    }
    if (d.daMembers.length || d.kerberoastableToDA.length) {
      parts.push(
        `## Active Directory\nDomain Admins: ${d.daMembers.join(", ") || "none"}\n` +
          `Kerberoastable with path to DA: ${d.kerberoastableToDA.join(", ") || "none"}\n` +
          `DCSync principals: ${d.dcsync.join(", ") || "none"}\n` +
          `DA sessions: ${d.daSessions.map((s) => `${s.user}@${s.computer}`).join(", ") || "none"}`,
      );
    }
    if (d.machineLinks.length) {
      parts.push(
        `## Same machine across sources (AD computer = scanned host / agent device)\n` +
          d.machineLinks
            .slice(0, 40)
            .map((l) => `- ${l.computer}: hosts ${l.hosts.join(", ") || "none"}; devices ${l.devices.join(", ") || "none"} (matched by ${l.methods.join("/")})`)
            .join("\n"),
      );
    }
  } catch (err) {
    parts.push(`(graph summary unavailable: ${err instanceof Error ? err.message : String(err)})`);
  }

  const last = [...req.messages].reverse().find((m) => m.role === "user");
  if (last) {
    try {
      const hits = await retrieve(last.content);
      if (hits.length) parts.push(`## Graph nodes matching the question\n${hits.map((h) => `- ${h}`).join("\n")}`);
    } catch (err) {
      parts.push(`(graph search failed: ${err instanceof Error ? err.message : String(err)})`);
    }
  }
  if (req.selected) {
    parts.push(`## Node currently selected in the UI (${req.page ?? ""})\n${JSON.stringify(compact(req.selected))}`);
  }
  return parts.join("\n\n").slice(0, 24_000);
}

export async function POST(request: NextRequest) {
  const denied = await requireRole("viewer");
  if (denied) return denied;
  const lang = await serverLang();
  const { ai: t, api } = i18n(lang);
  const wait = limiter.hit(clientAddress(request.headers));
  if (wait) {
    return NextResponse.json(
      { error: t.tooMany(Math.ceil(wait / 60_000)) },
      { status: 429, headers: { "Retry-After": String(Math.ceil(wait / 1000)) } },
    );
  }
  let body: ChatRequest;
  try {
    body = (await request.json()) as ChatRequest;
  } catch {
    return NextResponse.json({ error: api.invalid("JSON") }, { status: 400 });
  }
  const messages = (Array.isArray(body?.messages) ? body.messages : [])
    .filter((m) => (m?.role === "user" || m?.role === "assistant") && typeof m.content === "string")
    .slice(-10)
    .map((m) => ({ role: m.role, content: m.content.slice(0, 4000) }));
  if (!messages.length) return NextResponse.json({ error: api.noQuestion }, { status: 400 });

  const context = await buildContext({ ...body, messages }, lang);

  let upstream: Response;
  try {
    upstream = await openChat(LLM, [{ role: "system", content: systemMessage(context, lang) }, ...messages], request.signal);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return NextResponse.json(
      { error: LLM.api === "openai" ? t.unreachableOpenai(LLM.url, detail) : t.unreachable(LLM.url, detail, LLM.model) },
      { status: 503 },
    );
  }
  if (!upstream.ok || !upstream.body) {
    const text = await upstream.text().catch(() => "");
    if (upstream.status === 429) {
      // The model server's own limit, e.g. on parallel requests.
      console.warn("assistant: the model server is busy:", text.slice(0, 300));
      return NextResponse.json({ error: t.busy }, { status: 429, headers: { "Retry-After": "30" } });
    }
    return NextResponse.json(
      { error: t.upstream(upstream.status, `${text.slice(0, 300) || t.noBody}${upstream.status === 404 && LLM.api === "ollama" ? t.pullHint(LLM.model) : ""}`) },
      { status: 502 },
    );
  }

  // Forward the streamed answer as plain text.
  const reader = upstream.body.getReader();
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let buffer = "";
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      // Read on until there is text to pass on: a pull that enqueues nothing is
      // not repeated, so the answer would hang on a chunk without content.
      for (let sent = false; !sent; ) {
        const { value, done } = await reader.read();
        if (done) {
          controller.close();
          return;
        }
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";
        for (const line of lines) {
          const chunk = parseChunk(LLM.api, line);
          const text = chunk.error ? `\n\n${t.streamError(chunk.error)}` : chunk.text;
          if (!text) continue;
          controller.enqueue(encoder.encode(text));
          sent = true;
        }
      }
    },
    cancel() {
      reader.cancel().catch(() => {});
    },
  });
  return new Response(stream, {
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", "X-Itopsy-Model": LLM.model },
  });
}
