// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// AI infrastructure: LLM servers, notebooks, ML platforms and vector stores
// found by nmap, and AI/ML packages found in SBOMs. Pure functions, no I/O.

export type AiServiceKind = "ollama" | "llmApi" | "ray" | "jupyter" | "mlflow" | "mlUi" | "vectorDb";

interface AiServiceRule {
  kind: AiServiceKind;
  /** Ports that identify the service on their own (not generic web ports). */
  ports: number[];
  /** Matched against nmap's service name, product and version. */
  match: RegExp;
  severity: "Critical" | "High" | "Medium";
}

// Order matters: the first matching rule wins.
export const AI_SERVICE_RULES: AiServiceRule[] = [
  // Ray's dashboard/job API runs code by design and has no authentication (ShadowRay).
  { kind: "ray", ports: [8265], match: /\bray\b.*dashboard|anyscale/i, severity: "Critical" },
  // Ollama has no authentication: anyone can run, pull, copy or delete models.
  { kind: "ollama", ports: [11434], match: /ollama/i, severity: "High" },
  { kind: "jupyter", ports: [], match: /jupyter|ipython/i, severity: "High" },
  {
    kind: "llmApi",
    ports: [],
    match: /vllm|text-generation-inference|\btgi\b|llama\.cpp|llama-server|localai|lm studio|litellm|openai-compatible|triton inference|open webui/i,
    severity: "Medium",
  },
  { kind: "mlflow", ports: [], match: /mlflow/i, severity: "High" },
  { kind: "mlUi", ports: [7860, 8188], match: /gradio|comfyui|streamlit/i, severity: "Medium" },
  { kind: "vectorDb", ports: [6333, 6334, 19530], match: /qdrant|milvus|chroma|weaviate/i, severity: "Medium" },
];

export interface ServiceLike {
  port: number;
  name: string;
  product: string;
  version: string;
}

export function aiServiceRule(s: ServiceLike): AiServiceRule | undefined {
  const text = `${s.name} ${s.product} ${s.version}`;
  return AI_SERVICE_RULES.find((r) => r.match.test(text)) ?? AI_SERVICE_RULES.find((r) => r.ports.includes(s.port));
}

/**
 * AI/ML packages by name, as Syft reports them (PyPI, npm, Go, Maven…).
 * Exact names, then prefixes for package families.
 */
const AI_PACKAGES = new Set([
  "torch", "pytorch", "torchvision", "tensorflow", "tensorflow-gpu", "keras", "jax", "jaxlib", "flax",
  "transformers", "diffusers", "accelerate", "peft", "trl", "sentence-transformers", "bitsandbytes", "xformers",
  "huggingface-hub", "huggingface_hub", "safetensors", "tokenizers", "tiktoken", "datasets",
  "onnx", "onnxruntime", "onnxruntime-gpu", "openvino", "tensorrt",
  "langchain", "langgraph", "langsmith", "llama-index", "llama_index", "llama-cpp-python", "ctransformers",
  "openai", "anthropic", "cohere", "mistralai", "google-generativeai", "google-genai", "groq", "ollama", "litellm",
  "mcp", "fastmcp", "vllm", "sglang", "autogen", "pyautogen", "crewai", "semantic-kernel", "dspy", "haystack-ai",
  "mlflow", "ray", "gradio", "streamlit", "chromadb", "qdrant-client", "pymilvus", "weaviate-client", "pinecone",
  "pinecone-client", "faiss-cpu", "faiss-gpu",
  "@huggingface/inference", "@huggingface/transformers", "@xenova/transformers", "@tensorflow/tfjs", "@tensorflow/tfjs-node",
  "@google/generative-ai", "@google/genai", "@mistralai/mistralai", "ollama-js", "langchain-js", "llamaindex",
  "github.com/ollama/ollama", "github.com/sashabaranov/go-openai", "github.com/tmc/langchaingo", "github.com/mark3labs/mcp-go",
]);
const AI_PREFIXES = [
  "langchain-", "langchain_", "@langchain/", "llama-index-", "llama_index.", "@llamaindex/",
  "@modelcontextprotocol/", "@anthropic-ai/", "@ai-sdk/", "@openai/", "@qdrant/", "@pinecone-database/",
  "github.com/modelcontextprotocol/", "github.com/anthropics/", "github.com/openai/", "github.com/ollama/",
  "github.com/google/generative-ai-go", "google.golang.org/genai", "github.com/qdrant/", "github.com/milvus-io/",
  "io.modelcontextprotocol", "dev.langchain4j", "com.openai", "com.anthropic",
];

export function isAiPackage(name: string): boolean {
  const n = name.toLowerCase();
  return AI_PACKAGES.has(n) || AI_PREFIXES.some((p) => n.startsWith(p));
}

/**
 * Regex equivalent of isAiPackage for Cypher's =~, which must match the whole
 * (lower-cased) name.
 */
export function aiPackageRegex(): string {
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  return `^(${[...AI_PACKAGES].map(esc).join("|")}|(${AI_PREFIXES.map(esc).join("|")}).*)$`;
}
