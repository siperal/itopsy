// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import { parseMarkdown } from "./markdown.ts";

const starts = (text: string) =>
  parseMarkdown(text).flatMap((b) => (b.type === "numbers" ? [b.start] : []));

test("numbering continues across bullets", () => {
  assert.deepEqual(
    parseMarkdown("Fix:\n1. **A**:\n- a1\n- a2\n1. **B**:\n- b1"),
    [
      { type: "paragraph", text: "Fix:" },
      { type: "numbers", start: 1, items: ["**A**:"] },
      { type: "bullets", items: ["a1", "a2"] },
      { type: "numbers", start: 2, items: ["**B**:"] },
      { type: "bullets", items: ["b1"] },
    ],
  );
  assert.deepEqual(starts("1. A\n   - a\n2. B\n   - b\n3. C"), [1, 2, 3]);
  assert.deepEqual(starts("1. A\n- a\n\n1. B\n- b\n\n1. C"), [1, 2, 3]);
  assert.deepEqual(starts("1. A\n```\ncmd\n```\n1. B"), [1, 2]);
});

test("numbering starts over in a new list", () => {
  assert.deepEqual(starts("1. A\n2. B\n\nThen:\n1. C"), [1, 1]);
  assert.deepEqual(starts("1. A\n- a\n## Next\n1. B"), [1, 1]);
  assert.deepEqual(starts("- a\n  1. x\n  2. y\n- b\n  1. z"), [1, 1]);
  assert.deepEqual(starts("1. A\nmore on A\n2. B"), [1, 2]);
});

test("other blocks", () => {
  assert.deepEqual(parseMarkdown("1. a\n2. b"), [
    { type: "numbers", start: 1, items: ["a", "b"] },
  ]);
  assert.deepEqual(
    parseMarkdown("# T\n\n- a\n* b\n```sh\n1. not a list\n```"),
    [
      { type: "heading", text: "T" },
      { type: "bullets", items: ["a", "b"] },
      { type: "code", text: "1. not a list" },
    ],
  );
  assert.deepEqual(parseMarkdown("```\nstill streaming"), [
    { type: "code", text: "still streaming" },
  ]);
  assert.deepEqual(parseMarkdown(""), []);
});
