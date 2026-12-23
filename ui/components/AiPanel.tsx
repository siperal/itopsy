// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useItopsyData } from "@/app/context";
import { rich, useI18n } from "@/lib/i18n/client";
import type { ItopsyNode } from "@/lib/itopsy";
import { parseMarkdown, type MarkdownBlock } from "@/lib/markdown";
import { failureText } from "@/lib/utils";
import { ArrowPathIcon, PaperAirplaneIcon, SparklesIcon, StopIcon, TrashIcon, XMarkIcon } from "@heroicons/react/24/outline";
import { usePathname } from "next/navigation";
import { KeyboardEvent, ReactNode, useCallback, useEffect, useRef, useState } from "react";

interface Msg {
  role: "user" | "assistant";
  content: string;
  error?: boolean;
  context?: string;
}

const STORE_KEY = "itopsy_ai_chat";

// --- minimal, safe markdown: headings, bullets, numbered lists, **bold**, `code`, ``` blocks
function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    out.push(
      t.startsWith("**") ? (
        <strong key={i++}>{t.slice(2, -2)}</strong>
      ) : (
        <code key={i++} className="rounded bg-mist-100 px-1 font-mono text-[0.85em]">
          {t.slice(1, -1)}
        </code>
      ),
    );
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function MarkdownPart({ block }: { block: MarkdownBlock }) {
  switch (block.type) {
    case "heading":
      return <p className="mt-1 font-semibold text-mist-800">{inline(block.text)}</p>;
    case "paragraph":
      return <p>{inline(block.text)}</p>;
    case "code":
      return <pre className="overflow-x-auto rounded bg-mist-800 p-2 font-mono text-xs text-mist-50">{block.text}</pre>;
    case "numbers":
      return (
        <ol start={block.start} className="list-decimal space-y-0.5 pl-5">
          {block.items.map((it, i) => (
            <li key={i}>{inline(it)}</li>
          ))}
        </ol>
      );
    case "bullets":
      return (
        <ul className="list-disc space-y-0.5 pl-5">
          {block.items.map((it, i) => (
            <li key={i}>{inline(it)}</li>
          ))}
        </ul>
      );
  }
}

function Markdown({ text }: { text: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      {parseMarkdown(text).map((b, i) => (
        <MarkdownPart key={i} block={b} />
      ))}
    </div>
  );
}

function nodeContext(node: ItopsyNode | null): Record<string, unknown> | null {
  if (!node) return null;
  const { kind, label } = node as unknown as { kind: string; label: string };
  return { ...(JSON.parse(JSON.stringify(node)) as Record<string, unknown>), kind, label };
}

export default function AiPanel() {
  const { isAiPanelOpen, setIsAiPanelOpen, aiRequest, status } = useItopsyData();
  const { t: all } = useI18n();
  const t = all.ai;
  const pathname = usePathname();
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [node, setNode] = useState<ItopsyNode | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  // Keep the conversation for the browser session.
  useEffect(() => {
    try {
      const raw = sessionStorage.getItem(STORE_KEY);
      // eslint-disable-next-line react-hooks/set-state-in-effect
      if (raw) setMessages(JSON.parse(raw) as Msg[]);
    } catch {}
  }, []);
  useEffect(() => {
    if (!busy) sessionStorage.setItem(STORE_KEY, JSON.stringify(messages.slice(-30)));
  }, [messages, busy]);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [messages]);

  useEffect(() => {
    if (isAiPanelOpen) inputRef.current?.focus();
  }, [isAiPanelOpen]);

  const send = useCallback(
    async (question: string, ctxNode: ItopsyNode | null) => {
      const q = question.trim();
      if (!q || busy) return;
      const history: Msg[] = [
        ...messages.filter((m) => !m.error),
        { role: "user", content: q, context: ctxNode ? `${(ctxNode as unknown as { label: string }).label}` : undefined },
      ];
      setMessages([...history, { role: "assistant", content: "" }]);
      setInput("");
      setBusy(true);
      const ctrl = new AbortController();
      abortRef.current = ctrl;
      const patch = (fn: (m: Msg) => Msg) =>
        setMessages((ms) => {
          const copy = [...ms];
          copy[copy.length - 1] = fn(copy[copy.length - 1]);
          return copy;
        });
      try {
        const res = await fetch("/api/ai", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            messages: history.map(({ role, content }) => ({ role, content })),
            page: pathname,
            selected: nodeContext(ctxNode),
          }),
          signal: ctrl.signal,
        });
        if (!res.ok || !res.body) {
          const j = await res.json().catch(() => ({}));
          throw new Error(j.error ?? `${res.status} ${res.statusText}`);
        }
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          const chunk = dec.decode(value, { stream: true });
          patch((m) => ({ ...m, content: m.content + chunk }));
        }
      } catch (err) {
        if (ctrl.signal.aborted) patch((m) => ({ ...m, content: m.content + `\n\n_${t.stopped}_` }));
        else patch((m) => ({ ...m, error: true, content: failureText(err, all) }));
      } finally {
        setBusy(false);
        abortRef.current = null;
      }
    },
    [busy, messages, pathname, all, t],
  );

  // Questions coming from elsewhere in the UI (Ask AI buttons).
  const lastReq = useRef<number>(0);
  useEffect(() => {
    if (!aiRequest || aiRequest.at === lastReq.current) return;
    lastReq.current = aiRequest.at;
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setNode(aiRequest.node);
    if (aiRequest.question) void send(aiRequest.question, aiRequest.node);
  }, [aiRequest, send]);

  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      void send(input, node);
    }
    if (e.key === "Escape") setIsAiPanelOpen(false);
  };

  const ai = status?.ai;
  // An OpenAI-style server is not necessarily local, and Ollama commands do not apply to it.
  const openai = ai?.api === "openai";
  const suggestions = t.suggestions[pathname] ?? t.suggestions["/insights"];

  return (
    <aside
      aria-hidden={!isAiPanelOpen}
      className={`fixed top-0 right-0 z-20 flex h-dvh w-[min(30rem,100vw)] flex-col border-l border-mist-200 bg-white shadow-2xl transition-transform duration-300 ease-out ${
        isAiPanelOpen ? "translate-x-0" : "pointer-events-none translate-x-full"
      }`}
    >
      <header className="flex items-center gap-2 border-b border-mist-200 bg-mist-50 px-4 py-2.5">
        <SparklesIcon className="size-5 text-mist-600" />
        <div className="min-w-0 flex-1">
          <div className="font-display text-lg leading-tight font-semibold text-mist-700">{t.title}</div>
          <div className="flex items-center gap-1.5 text-xs text-mist-500" title={ai?.detail}>
            <span className={`size-2 rounded-full ${!ai ? "bg-mist-300" : ai.ok ? "bg-green-600" : "bg-red-600"}`} />
            <span className="truncate">{!ai ? t.checking : ai.ok ? (openai ? ai.detail : t.local(ai.detail)) : t.unavailable}</span>
          </div>
        </div>
        <button
          title={t.clear}
          onClick={() => {
            abortRef.current?.abort();
            setMessages([]);
            setNode(null);
          }}
          className="rounded p-1 text-mist-500 hover:bg-mist-200"
        >
          <TrashIcon className="size-5" />
        </button>
        <button title={t.close} onClick={() => setIsAiPanelOpen(false)} className="rounded p-1 text-mist-500 hover:bg-mist-200">
          <XMarkIcon className="size-5" />
        </button>
      </header>

      <div ref={scrollRef} className="flex-1 overflow-y-auto px-4 py-3 text-sm text-mist-800">
        {messages.length === 0 && (
          <div className="flex flex-col gap-3 text-mist-600">
            <p>{openai ? t.introOpenai : t.intro}</p>
            {ai && !ai.ok && (
              <p className="rounded-md border border-amber-200 bg-amber-50 p-2 text-xs text-amber-800">
                {ai.code === "not_running" ? (openai ? t.notReachable : t.notRunning) : `${ai.detail}.`}{" "}
                {rich(openai ? t.howToStartOpenai : t.howToStart)}
              </p>
            )}
            <div className="flex flex-col gap-1.5">
              {suggestions.map((s) => (
                <button
                  key={s}
                  onClick={() => void send(s, node)}
                  className="rounded-md border border-mist-200 px-3 py-1.5 text-left hover:bg-mist-50"
                >
                  {s}
                </button>
              ))}
            </div>
          </div>
        )}
        <div className="flex flex-col gap-3">
          {messages.map((m, i) =>
            m.role === "user" ? (
              <div key={i} className="ml-8 self-end rounded-lg bg-mist-700 px-3 py-2 whitespace-pre-wrap text-white">
                {m.context && <div className="mb-1 text-xs text-mist-300">{t.about(m.context)}</div>}
                {m.content}
              </div>
            ) : (
              <div
                key={i}
                className={`mr-4 rounded-lg px-3 py-2 ${m.error ? "border border-red-200 bg-red-50 text-red-800" : "bg-mist-50"}`}
              >
                {m.content ? (
                  m.error ? (
                    m.content
                  ) : (
                    <Markdown text={m.content} />
                  )
                ) : (
                  <span className="inline-flex items-center gap-2 text-mist-500">
                    <ArrowPathIcon className="size-4 animate-spin" /> {t.reading}
                  </span>
                )}
              </div>
            ),
          )}
        </div>
      </div>

      <div className="border-t border-mist-200 p-3">
        {node && (
          <div className="mb-2 flex items-center gap-2 rounded bg-mist-100 px-2 py-1 text-xs text-mist-700">
            <span className="truncate">
              {rich(t.context, { node: () => <strong>{(node as unknown as { label: string }).label}</strong> })}
            </span>
            <button onClick={() => setNode(null)} className="ml-auto text-mist-500 hover:text-mist-800" title={t.removeContext}>
              <XMarkIcon className="size-4" />
            </button>
          </div>
        )}
        <div className="flex items-end gap-2">
          <textarea
            ref={inputRef}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={onKey}
            rows={2}
            placeholder={t.placeholder}
            className="max-h-40 min-h-[2.75rem] flex-1 resize-y rounded-md border border-mist-200 px-2 py-1.5 text-sm outline-none focus:border-mist-400"
          />
          {busy ? (
            <button onClick={() => abortRef.current?.abort()} title={t.stop} className="rounded-md bg-mist-200 p-2 text-mist-700 hover:bg-mist-300">
              <StopIcon className="size-5" />
            </button>
          ) : (
            <button
              onClick={() => void send(input, node)}
              disabled={!input.trim()}
              title={t.send}
              className="rounded-md bg-cta p-2 text-white hover:bg-cta-hover disabled:opacity-40"
            >
              <PaperAirplaneIcon className="size-5" />
            </button>
          )}
        </div>
      </div>
    </aside>
  );
}
