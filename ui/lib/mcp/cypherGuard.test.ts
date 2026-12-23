// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Run with: npm test
import { test } from "node:test";
import assert from "node:assert/strict";
import { guardCypher } from "./cypherGuard.ts";

const ok = (q: string) => {
  const r = guardCypher(q);
  assert.ok(r.ok, `refused: ${q} (${!r.ok && r.reason})`);
  return r.ok ? r.query : "";
};
const refused = (q: string) => assert.equal(guardCypher(q).ok, false, `accepted: ${q}`);

test("accepts read queries", () => {
  ok("MATCH (n:Device) RETURN n.id");
  ok("OPTIONAL MATCH (n) RETURN count(n)");
  ok("UNWIND [1,2] AS x RETURN x");
  ok("MATCH (n) WHERE n.name = 'DELETE ME; CREATE (x)' RETURN n");
  ok("MATCH (n) WHERE n.set = 1 AND n.`create` = 2 RETURN n // CREATE in a comment");
  ok("MATCH (n) WHERE n.name = $merge RETURN n");
  ok("MATCH (n) RETURN n;");
});

test("refuses writes, procedures and admin commands", () => {
  for (const q of [
    "CREATE (n:X)",
    "MATCH (n) DETACH DELETE n",
    "MATCH (n) SET n.x = 1 RETURN n",
    "match (n) set n.x = 1 return n",
    "MATCH (n) REMOVE n.x RETURN n",
    "MATCH (n) MERGE (m:X) RETURN m",
    "MATCH (n) CALL db.labels() YIELD label RETURN label",
    "MATCH (n) FOREACH (x IN [1] | CREATE (:Y)) RETURN n",
    "LOAD CSV FROM 'file:///etc/passwd' AS r RETURN r",
    "DROP INDEX ON :X(y)",
    "SHOW USERS",
    "STORAGE MODE IN_MEMORY_ANALYTICAL",
    "MATCH (n) RETURN n; MATCH (m) DETACH DELETE m",
    "MATCH (n) WHERE n.x = 'unterminated RETURN n",
    "MATCH (n) /* open comment RETURN n",
    "MATCH (n)",
    "",
  ]) refused(q);
});

test("caps the number of rows", () => {
  assert.equal(ok("MATCH (n) RETURN n"), "MATCH (n) RETURN n LIMIT 200");
  assert.equal(ok("MATCH (n) RETURN n LIMIT 5"), "MATCH (n) RETURN n LIMIT 5");
  assert.equal(ok("MATCH (n) RETURN n LIMIT 100000"), "MATCH (n) RETURN n LIMIT 200");
});
