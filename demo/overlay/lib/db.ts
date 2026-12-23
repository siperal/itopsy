// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// The sample graphs, fetched as static files. There is no database: code that
// reaches a live query has missed its isMock() branch.
import { BUILD, MOCKS } from "@/demo/generated";
import type { GraphPayload } from "./graph";
import type { Lang } from "./i18n/lang";

export function dataSource(): "mock" | "memgraph" {
  return "mock";
}
export const isMock = () => true;

function live(): never {
  throw new Error("The demo has no database");
}
/* eslint-disable @typescript-eslint/no-unused-vars */
export async function readRows<T = Record<string, unknown>>(query: string, params: Record<string, unknown> = {}): Promise<T[]> {
  return live();
}
export async function readGraph(query: string, params: Record<string, unknown> = {}): Promise<GraphPayload> {
  return live();
}
/* eslint-enable @typescript-eslint/no-unused-vars */

const cache = new Map<string, Promise<unknown>>();
export async function readMock<T = GraphPayload>(name: string): Promise<T> {
  if (!MOCKS.has(name)) throw new Error(`no sample data: ${name}`);
  let data = cache.get(name);
  if (!data) {
    data = fetch(`/demo-data/${name}.json?v=${BUILD}`).then((r) => {
      if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
      return r.json();
    });
    data.catch(() => cache.delete(name));
    cache.set(name, data);
  }
  return data as Promise<T>;
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export function errorMessage(err: unknown, lang: Lang): string {
  return err instanceof Error ? err.message : String(err);
}
