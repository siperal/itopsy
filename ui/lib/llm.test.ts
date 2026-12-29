// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import {
  chatRequest,
  hasModel,
  llmConfig,
  modelsRequest,
  openChat,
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

test("reasoning effort and answer length are sent only when set", () => {
  const llm = llmConfig({
    ITOPSY_OPENAI_URL: "http://llm/v1",
    ITOPSY_OPENAI_REASONING_EFFORT: "none",
    ITOPSY_OPENAI_MAX_TOKENS: "3000",
  });
  const body = JSON.parse(chatRequest(llm, question).body);
  assert.equal(body.reasoning_effort, "none");
  assert.equal(body.max_tokens, 3000);
});

test("a server that refuses the temperature is asked without one", async () => {
  const seen: boolean[] = [];
  const server = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    const { model, temperature } = JSON.parse(body);
    seen.push(temperature !== undefined);
    const bad =
      model === "broken"
        ? "max_tokens is too large"
        : temperature !== undefined && "temperature is not supported";
    res
      .writeHead(bad ? 400 : 200)
      .end(bad ? JSON.stringify({ error: { message: bad } }) : "data: [DONE]");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const ask = (model: string) => openChat({ ...openai, url, model }, question);
  try {
    assert.equal((await ask("strict")).status, 200);
    assert.equal((await ask("strict")).status, 200);
    assert.deepEqual(
      seen,
      [true, false, false],
      "remembered after the first time",
    );
    const broken = await ask("broken");
    assert.equal(broken.status, 400);
    assert.match(
      await broken.text(),
      /max_tokens/,
      "other errors stay readable",
    );
    assert.equal(seen.length, 4, "and are not retried");
  } finally {
    server.close();
  }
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
