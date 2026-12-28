// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { ATTRIBUTION, ATTRIBUTION_URL } from "./legal.ts";

const root = path.join(import.meta.dirname, "../..");
const read = (p: string) => fs.readFileSync(path.join(root, p), "utf8");

// Each image is built from its own directory, so the texts exist in copies.
test("copies of LICENSE and NOTICE match the originals", () => {
  for (const dir of ["keycloak"]) {
    assert.equal(read(`${dir}/LICENSE`), read("LICENSE"), dir);
    assert.equal(read(`${dir}/NOTICE`), read("NOTICE"), dir);
  }
  assert.equal(read("ui/public/licenses/Apache-2.0.txt"), read("LICENSE"));
  assert.equal(read("collector/LICENSE"), read("LICENSE"));
  assert.equal(read("ui/public/licenses/NOTICE.txt"), read("NOTICE"));
});

test("the UI shows the attribution line of NOTICE", () => {
  assert.ok(read("NOTICE").includes(`${ATTRIBUTION}, ${ATTRIBUTION_URL}\n`));
});
