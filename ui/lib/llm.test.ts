// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  chatRequest,
  hasModel,
  llmConfig,
  modelsRequest,
  parseChunk,
} from "./llm.ts";

const ollama = llmConfig({});
const openai = llmConfig({
  ITOPSY_OPENAI_URL: "http://llm:9931/v1/",
  ITOPSY_OPENAI_MODEL: "org/m:Q4",
  ITOPSY_OPENAI_API_KEY: "k",
});
const question = [{ role: "user", content: "hi" }];

test("Ollama is the default, also with empty or generic OpenAI variables", () => {
  assert.deepEqual(ollama, {
    api: "ollama",
    url: "http://localhost:11434",
    model: "gemma4:12b",
    apiKey: "",
  });
  assert.equal(llmConfig({ ITOPSY_OPENAI_URL: "" }).api, "ollama");
  assert.equal(
    llmConfig({
      OPENAI_BASE_URL: "https://api.example/v1",
      OPENAI_API_KEY: "k",
    }).api,
    "ollama",
  );
});

test("requests use the API's paths, options and key", () => {
  assert.equal(modelsRequest(ollama).url, "http://localhost:11434/api/tags");
  assert.deepEqual(modelsRequest(openai), {
    url: "http://llm:9931/v1/models",
    headers: { Authorization: "Bearer k" },
  });

  const a = chatRequest(ollama, question);
  assert.equal(a.url, "http://localhost:11434/api/chat");
  assert.equal(a.headers.Authorization, undefined);
  assert.equal(JSON.parse(a.body).options.num_ctx, 16384);

  const b = chatRequest(openai, question);
  assert.equal(b.url, "http://llm:9931/v1/chat/completions");
  assert.equal(b.headers.Authorization, "Bearer k");
  assert.deepEqual(JSON.parse(b.body), {
    model: "org/m:Q4",
    stream: true,
    temperature: 0.2,
    messages: question,
  });
});

test("the configured model is looked up in the server's list", () => {
  assert.ok(hasModel(ollama, { models: [{ name: "gemma4:12b" }] }));
  assert.ok(!hasModel(ollama, { models: [{ name: "other:1b" }] }));
  assert.ok(hasModel(openai, { data: [{ id: "org/m:Q4" }] }));
  assert.ok(
    hasModel(openai, { data: [{ id: "file.gguf", aliases: ["org/m:Q4"] }] }),
  );
  assert.ok(!hasModel(openai, { data: [{ id: "org/m" }] }));
  assert.ok(!hasModel(openai, {}));
});

test("streamed lines", () => {
  assert.deepEqual(parseChunk("ollama", '{"message":{"content":"Hi"}}'), {
    text: "Hi",
  });
  assert.deepEqual(parseChunk("ollama", '{"error":"boom"}'), { error: "boom" });
  assert.deepEqual(
    parseChunk(
      "openai",
      'data: {"choices":[{"delta":{"content":" there"}}]}\r',
    ),
    { text: " there" },
  );
  assert.deepEqual(parseChunk("openai", 'data: {"error":{"message":"boom"}}'), {
    error: "boom",
  });
  for (const line of [
    "",
    ": ping",
    "data: [DONE]",
    'data: {"choices":[]}',
    'data: {"choices":[{"delta":{"content":null}}]}',
  ])
    assert.equal(parseChunk("openai", line).text, undefined, line);
});
