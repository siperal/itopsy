// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { aiPackageRegex, aiServiceRule, isAiPackage } from "./ai.ts";

const svc = (port: number, name = "", product = "", version = "") => ({ port, name, product, version });

test("AI services by port and by fingerprint", () => {
  assert.equal(aiServiceRule(svc(11434, "http", "Golang net/http server"))?.kind, "ollama");
  assert.equal(aiServiceRule(svc(8265, "http"))?.kind, "ray");
  assert.equal(aiServiceRule(svc(8888, "http", "Tornado httpd", "Jupyter Notebook"))?.kind, "jupyter");
  assert.equal(aiServiceRule(svc(8000, "http", "uvicorn", "vLLM"))?.kind, "llmApi");
  assert.equal(aiServiceRule(svc(5000, "http", "MLflow"))?.kind, "mlflow");
  assert.equal(aiServiceRule(svc(6333, "http"))?.kind, "vectorDb");
  // Generic web ports alone are not AI.
  assert.equal(aiServiceRule(svc(8000, "http", "nginx")), undefined);
  assert.equal(aiServiceRule(svc(8080, "http-proxy")), undefined);
});

test("AI packages", () => {
  for (const n of ["torch", "Transformers", "langchain-community", "@langchain/core", "@modelcontextprotocol/sdk", "github.com/mark3labs/mcp-go", "llama-index-core"])
    assert.ok(isAiPackage(n), n);
  for (const n of ["express", "rays", "torchmetrics-fake", "openai-ish", "mcpx"]) assert.ok(!isAiPackage(n), n);
});

test("the Cypher regex agrees with isAiPackage", () => {
  const re = new RegExp(aiPackageRegex());
  for (const n of ["torch", "langchain-community", "@langchain/core", "github.com/mark3labs/mcp-go", "express", "rays", "mcpx"])
    assert.equal(re.test(n), isAiPackage(n), n);
});
