// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// The assistant's model server: Ollama, or any server with an OpenAI-style API
// (llama.cpp, vLLM, LM Studio, ...). Pure functions, no I/O.

export type LlmApi = "ollama" | "openai";

export interface LlmConfig {
  api: LlmApi;
  url: string;
  model: string;
  apiKey: string;
}

/**
 * ITOPSY_OPENAI_URL selects the OpenAI-style API. The variables are not called
 * OPENAI_*: one left in the shell must not send graph data to another server.
 */
export function llmConfig(env: Record<string, string | undefined>): LlmConfig {
  const openai = env.ITOPSY_OPENAI_URL?.trim();
  if (openai)
    return {
      api: "openai",
      url: openai.replace(/\/+$/, ""),
      model: env.ITOPSY_OPENAI_MODEL?.trim() ?? "",
      apiKey: env.ITOPSY_OPENAI_API_KEY?.trim() ?? "",
    };
  return {
    api: "ollama",
    url: (env.OLLAMA_HOST || "http://localhost:11434").replace(/\/+$/, ""),
    model: env.OLLAMA_MODEL || "gemma4:12b",
    apiKey: "",
  };
}

export const LLM = llmConfig(process.env);

function headers(llm: LlmConfig): Record<string, string> {
  return llm.apiKey ? { Authorization: `Bearer ${llm.apiKey}` } : {};
}

/** The request that lists the server's models. */
export function modelsRequest(llm: LlmConfig): {
  url: string;
  headers: Record<string, string>;
} {
  return {
    url: `${llm.url}${llm.api === "openai" ? "/models" : "/api/tags"}`,
    headers: headers(llm),
  };
}

/** Whether the server's model list contains the configured model. */
export function hasModel(llm: LlmConfig, list: unknown): boolean {
  if (llm.api === "openai") {
    const { data } = (list ?? {}) as {
      data?: { id: string; aliases?: string[] }[];
    };
    return (data ?? []).some(
      (m) => m.id === llm.model || !!m.aliases?.includes(llm.model),
    );
  }
  const { models } = (list ?? {}) as { models?: { name: string }[] };
  return (models ?? []).some(
    ({ name }) =>
      name === llm.model ||
      name.startsWith(llm.model + ":") ||
      llm.model.startsWith(name),
  );
}

/** The request for a streamed answer. */
export function chatRequest(
  llm: LlmConfig,
  messages: { role: string; content: string }[],
): { url: string; headers: Record<string, string>; body: string } {
  const temperature = 0.2;
  const body =
    llm.api === "openai"
      ? // This API has no setting for the context window: the server decides.
        { model: llm.model, stream: true, temperature, messages }
      : {
          model: llm.model,
          stream: true,
          // Reasoning tokens are not shown in the UI and would use up the context window.
          think: false,
          // The graph context alone can reach ~8k tokens; leave room for history and the answer.
          options: { temperature, num_ctx: 16384 },
          messages,
        };
  return {
    url: `${llm.url}${llm.api === "openai" ? "/chat/completions" : "/api/chat"}`,
    headers: { "Content-Type": "application/json", ...headers(llm) },
    body: JSON.stringify(body),
  };
}

/**
 * The text or error in one line of a streamed answer. Ollama sends NDJSON,
 * OpenAI-style servers send server-sent events ("data: {...}").
 */
export function parseChunk(
  api: LlmApi,
  line: string,
): { text?: string; error?: string } {
  let json = line.trim();
  if (api === "openai") {
    if (!json.startsWith("data:")) return {};
    json = json.slice(5);
  }
  let j: {
    message?: { content?: string };
    choices?: { delta?: { content?: string | null } }[];
    error?: string | { message?: string };
  } | null;
  try {
    j = JSON.parse(json);
  } catch {
    return {}; // blank line or [DONE]: nothing to show
  }
  if (j?.error)
    return {
      error:
        typeof j.error === "string"
          ? j.error
          : (j.error.message ?? JSON.stringify(j.error)),
    };
  return {
    text:
      (api === "openai"
        ? j?.choices?.[0]?.delta?.content
        : j?.message?.content) || undefined,
  };
}
