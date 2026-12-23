// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NextResponse } from "next/server";
import { errorMessage, isMock, readMock } from "./db";
import { GraphPayload } from "./graph";
import { serverLang } from "./i18n/server";

export const EMPTY_GRAPH: GraphPayload = { nodes: [], edges: [] };

/** Serve a mock file (or what a mock loader builds) in demo mode, otherwise run the live loader. */
export async function graphResponse(
  mock: string | null | (() => Promise<GraphPayload>),
  live: () => Promise<GraphPayload>,
): Promise<NextResponse> {
  try {
    if (isMock()) {
      if (typeof mock === "function") return NextResponse.json(await mock());
      return NextResponse.json(mock ? await readMock(mock) : EMPTY_GRAPH);
    }
    return NextResponse.json(await live());
  } catch (err) {
    return jsonError(err);
  }
}

/** Union of several graph payloads (nodes/edges deduplicated by id). */
export function mergeGraphs(...graphs: GraphPayload[]): GraphPayload {
  const nodes = new Map<number, GraphPayload["nodes"][number]>();
  const edges = new Map<number, GraphPayload["edges"][number]>();
  for (const g of graphs) {
    g.nodes.forEach((n) => nodes.set(n.id, n));
    g.edges.forEach((e) => edges.set(e.id, e));
  }
  return { nodes: [...nodes.values()], edges: [...edges.values()] };
}

export async function jsonError(err: unknown, status = 503) {
  console.error(err);
  return NextResponse.json(
    { error: errorMessage(err, await serverLang()) },
    { status },
  );
}
