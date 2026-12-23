// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { vulnerableIds } from "./issue.ts";

const edge = (start: number, label: string, vexStatus?: string) => ({ id: start, start, end: 99, label, vexStatus });

test("vulnerable nodes", () => {
  const ids = vulnerableIds([
    edge(1, "HAS_VULNERABILITY"),
    edge(2, "HAS_VULNERABILITY", "affected"),
    edge(3, "HAS_VULNERABILITY", "not_affected"),
    edge(4, "HAS_VULNERABILITY", "fixed"),
    edge(5, "DEPENDS_ON"),
    // One suppressed match does not clear the others.
    edge(6, "HAS_VULNERABILITY", "fixed"),
    edge(6, "HAS_VULNERABILITY", "under_investigation"),
  ]);
  assert.deepEqual([...ids].sort(), [1, 2, 6]);
});
