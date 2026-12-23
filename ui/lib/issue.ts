// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { BaseEdge } from "./graph";

export type IssueCategory = "Version" | "High"; // TODO
export type IssueLabel = "Missing" | "Unreleased" | "Incompatible" | "High";

export function isWeakVersion(v: string | undefined | null): IssueLabel | null {
  if (!v || v.length === 0) return "Missing";
  if (v.startsWith("v0.") || v.startsWith("0.")) return "Unreleased";
  if (v.includes("incompatible")) return "Incompatible";
  if (v === "UNKNOWN") return "Missing";
  return null;
}

/** VEX statuses that remove a vulnerability match. */
export const VEX_SUPPRESS = new Set(["not_affected", "fixed"]);

/** Nodes with at least one vulnerability that no VEX statement rules out. */
export function vulnerableIds(edges: BaseEdge[]): Set<number> {
  const ids = new Set<number>();
  for (const e of edges) {
    if (e.label === "HAS_VULNERABILITY" && !VEX_SUPPRESS.has(e.vexStatus ?? "")) ids.add(e.start);
  }
  return ids;
}
