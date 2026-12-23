// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import neo4j, { Driver, Record as Neo4jRecord } from "neo4j-driver";
import { promises as fs } from "fs";
import path from "path";
import { extractGraph } from "./memgraph";
import { GraphPayload } from "./graph";
import { messages } from "./i18n";
import type { Lang } from "./i18n/lang";

// Server-only: the browser never talks to Memgraph directly.
const uri = process.env.ITOPSY_MEMGRAPH_URI || "bolt://localhost:7687";
const user = process.env.ITOPSY_MEMGRAPH_USER || "";
const password = process.env.ITOPSY_MEMGRAPH_PASSWORD || "";

/** "mock" serves the bundled demo dataset (public demo), "memgraph" is live. */
export function dataSource(): "mock" | "memgraph" {
  return process.env.ITOPSY_DATA_SOURCE === "mock" ? "mock" : "memgraph";
}
export const isMock = () => dataSource() === "mock";

// One connection pool per server process; cached on globalThis so Next's dev
// hot reload does not leak a pool per edit.
const g = globalThis as unknown as { __itopsyDriver?: Driver };
export function driver(): Driver {
  if (!g.__itopsyDriver) {
    g.__itopsyDriver = neo4j.driver(
      uri,
      user ? neo4j.auth.basic(user, password) : undefined,
      { connectionTimeout: 5000, maxConnectionPoolSize: 20 },
    );
  }
  return g.__itopsyDriver;
}

export async function readRecords(
  query: string,
  params: Record<string, unknown> = {},
): Promise<Neo4jRecord[]> {
  const session = driver().session({ defaultAccessMode: neo4j.session.READ });
  try {
    const res = await session.executeRead((tx) => tx.run(query, params));
    return res.records;
  } finally {
    await session.close();
  }
}

/** Plain JS rows (Integers converted) for tabular queries. */
export async function readRows<T = Record<string, unknown>>(
  query: string,
  params: Record<string, unknown> = {},
): Promise<T[]> {
  const records = await readRecords(query, params);
  return records.map((r) => {
    const o: Record<string, unknown> = {};
    for (const k of r.keys) o[String(k)] = toPlain(r.get(k));
    return o as T;
  });
}

export async function readGraph(
  query: string,
  params: Record<string, unknown> = {},
): Promise<GraphPayload> {
  return extractGraph(await readRecords(query, params));
}

export function toPlain(v: unknown): unknown {
  if (neo4j.isInt(v)) return v.toNumber();
  if (Array.isArray(v)) return v.map(toPlain);
  if (v && typeof v === "object") {
    const o: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) o[k] = toPlain(val);
    return o;
  }
  return v;
}

const mockCache = new Map<string, unknown>();
export async function readMock<T = GraphPayload>(name: string): Promise<T> {
  if (!mockCache.has(name)) {
    const file = path.join(process.cwd(), "mock", `${name}.json`);
    mockCache.set(name, JSON.parse(await fs.readFile(file, "utf8")));
  }
  return mockCache.get(name) as T;
}

export function errorMessage(err: unknown, lang: Lang): string {
  const msg = err instanceof Error ? err.message : String(err);
  if (/ECONNREFUSED|ServiceUnavailable|Could not perform discovery|connect/i.test(msg))
    return messages(lang).api.dbUnreachable(uri);
  return msg;
}
