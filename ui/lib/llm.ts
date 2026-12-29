// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
// The assistant's model server: Ollama, or any server with an OpenAI-style API
// (llama.cpp, vLLM, LM Studio, or a hosted service). Only openChat does I/O.

export type LlmApi = "ollama" | "openai";

export interface LlmConfig {
  api: LlmApi;
  url: string;
  model: string;
  apiKey: string;
  /** Sent as reasoning_effort if set, e.g. "none". Not every server knows it. */
  reasoningEffort?: string;
  /** Longest answer in tokens; unset = the server's default. */
  maxTokens?: number;
}

/**
 * ITOPSY_OPENAI_URL selects the OpenAI-style API. The variables are not called
 * OPENAI_*: one left in the shell must not send graph data to another server.
 */
export function llmConfig(env: Record<string, string | undefined>): LlmConfig {
  const openai = env.ITOPSY_OPENAI_URL?.trim();
  const maxTokens = Number(env.ITOPSY_OPENAI_MAX_TOKENS);
  const reasoningEffort = env.ITOPSY_OPENAI_REASONING_EFFORT?.trim();
  if (openai)
    return {
      api: "openai",
      url: openai.replace(/\/+$/, ""),
      model: env.ITOPSY_OPENAI_MODEL?.trim() ?? "",
      apiKey: env.ITOPSY_OPENAI_API_KEY?.trim() ?? "",
      ...(reasoningEffort && { reasoningEffort }),
      ...(Number.isInteger(maxTokens) && maxTokens > 0 && { maxTokens }),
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
  sendTemperature = true,
): { url: string; headers: Record<string, string>; body: string } {
  const temperature = sendTemperature ? 0.2 : undefined;
  const body =
    llm.api === "openai"
      ? // This API has no setting for the context window: the server decides.
        {
          model: llm.model,
          stream: true,
          temperature,
          reasoning_effort: llm.reasoningEffort,
          max_tokens: llm.maxTokens,
          messages,
        }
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

// Servers (URL and model) that refused a temperature.
const noTemperature = new Set<string>();

/**
 * Asks for a streamed answer. Some hosted models, such as current Claude models,
 * answer 400 to any temperature but their own: ask those again without one.
 */
export async function openChat(
  llm: LlmConfig,
  messages: { role: string; content: string }[],
  signal?: AbortSignal,
): Promise<Response> {
  const key = `${llm.url} ${llm.model}`;
  const post = (sendTemperature: boolean) => {
    const { url, headers, body } = chatRequest(llm, messages, sendTemperature);
    return fetch(url, { method: "POST", headers, body, signal });
  };
  if (noTemperature.has(key)) return post(false);
  const res = await post(true);
  if (res.status !== 400 || !/temperature/i.test(await res.clone().text()))
    return res;
  await res.body?.cancel();
  const retry = await post(false);
  if (retry.ok) noTemperature.add(key);
  return retry;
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
