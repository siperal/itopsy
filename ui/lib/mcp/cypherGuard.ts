// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Checks ad-hoc Cypher from the MCP `run_cypher` tool before it reaches
// Memgraph. The query also runs in a read session, but Memgraph does not
// enforce the access mode, so this guard is the real barrier: it accepts one
// read-only statement and nothing else. No imports: tested with `node --test`.

export type GuardResult = { ok: true; query: string } | { ok: false; reason: string };

/** Clauses and commands that write, change the schema, or run procedures. */
const FORBIDDEN = [
  "CREATE", "MERGE", "DELETE", "DETACH", "SET", "REMOVE", "DROP", "FOREACH",
  "LOAD", "CALL", "ALTER", "GRANT", "DENY", "REVOKE", "INDEX", "CONSTRAINT",
  "TRIGGER", "STREAM", "STORAGE", "ANALYZE", "FREE", "DUMP", "SNAPSHOT",
  "REPLICA", "REGISTER", "TERMINATE", "USE", "IMPORT", "EXPORT", "DATABASE",
];
const FIRST = /^(OPTIONAL\s+MATCH|MATCH|WITH|UNWIND|RETURN)\b/;

/**
 * Replaces string literals, backtick identifiers and comments with blanks, so
 * keywords inside them ("name = 'DELETE'") are not mistaken for clauses.
 */
export function stripLiterals(q: string): string {
  let out = "";
  for (let i = 0; i < q.length; i++) {
    const c = q[i];
    if (c === "'" || c === '"' || c === "`") {
      let j = i + 1;
      while (j < q.length && q[j] !== c) j += q[j] === "\\" && c !== "`" ? 2 : 1;
      if (j >= q.length) return "\u0000"; // unterminated: refuse
      out += c === "`" ? " _id_ " : " '' ";
      i = j;
    } else if (c === "/" && q[i + 1] === "/") {
      while (i < q.length && q[i] !== "\n") i++;
      out += " ";
    } else if (c === "/" && q[i + 1] === "*") {
      const end = q.indexOf("*/", i + 2);
      if (end < 0) return "\u0000";
      out += " ";
      i = end + 1;
    } else out += c;
  }
  return out;
}

export function guardCypher(input: string, maxRows = 200): GuardResult {
  const query = input.trim().replace(/;\s*$/, "");
  if (!query) return { ok: false, reason: "empty query" };
  if (query.length > 4000) return { ok: false, reason: "query longer than 4000 characters" };
  const bare = stripLiterals(query);
  if (bare.includes("\u0000")) return { ok: false, reason: "unterminated string or comment" };
  if (bare.includes(";")) return { ok: false, reason: "only one statement is allowed" };

  const upper = bare.toUpperCase().replace(/\s+/g, " ").trim();
  if (!FIRST.test(upper)) {
    return { ok: false, reason: "the query must start with MATCH, OPTIONAL MATCH, WITH, UNWIND or RETURN" };
  }
  // A keyword counts unless it is a property access (n.set) or a parameter ($set).
  for (const word of FORBIDDEN) {
    if (new RegExp(`(^|[^.$\\w])${word}(?![\\w])`).test(upper)) {
      return { ok: false, reason: `${word} is not allowed: run_cypher is read-only` };
    }
  }
  if (!/\bRETURN\b/.test(upper)) return { ok: false, reason: "the query must RETURN something" };

  // Cap the result unless the query already ends with a LIMIT within the cap.
  const limit = upper.match(/\bLIMIT (\d+)$/);
  if (limit && Number(limit[1]) <= maxRows) return { ok: true, query };
  return { ok: true, query: limit ? query.replace(/\bLIMIT\s+\d+\s*$/i, `LIMIT ${maxRows}`) : `${query} LIMIT ${maxRows}` };
}
