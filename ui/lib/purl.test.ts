// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { GraphPayload } from "./graph.ts";
import { canonPurl, linkVulnerabilities, packagePurls } from "./purl.ts";

const graph = (nodes: object[], edges: object[]) => ({ nodes, edges }) as unknown as GraphPayload;

test("canonical package URLs", () => {
  assert.equal(canonPurl("pkg:npm/a@1"), "pkg:npm/a@1");
  assert.equal(canonPurl("pkg:npm/a@1?package-id=f00"), "pkg:npm/a@1");
  assert.equal(canonPurl("pkg:deb/a@1?arch=amd64&package-id=f00&distro=debian-12"), "pkg:deb/a@1?arch=amd64&distro=debian-12");
  assert.equal(canonPurl("pkg:golang/a@1?package-id=f00#sub/dir"), "pkg:golang/a@1#sub/dir");
  assert.equal(canonPurl("not-a-purl?package-id=1"), "not-a-purl?package-id=1");
});

test("vulnerabilities of SPDX packages", () => {
  const spdx = graph(
    [
      { id: 1, kind: "package", purl: "pkg:npm/a@1?package-id=x" },
      { id: 2, kind: "package", purl: "pkg:npm/a@1" },
      { id: 3, kind: "package", purl: "pkg:npm/a@2" },
      { id: 4, kind: "package", purl: "" },
      { id: 5, kind: "file" },
    ],
    [{ id: 50, start: 1, end: 3, label: "DEPENDENCY_OF" }],
  );
  assert.deepEqual(packagePurls(spdx), ["pkg:npm/a@1", "pkg:npm/a@2"]);

  const out = linkVulnerabilities(
    spdx,
    graph(
      [
        { id: 10, kind: "bomcomp", purl: "pkg:npm/a@1" },
        { id: 11, kind: "bomcomp", purl: "" },
        { id: 20, kind: "vuln" },
        { id: 21, kind: "vuln" },
      ],
      [
        { id: 60, start: 10, end: 20, label: "HAS_VULNERABILITY", fixedIn: "2", vexStatus: "affected" },
        // Components without a package URL match nothing, not every package without one.
        { id: 61, start: 11, end: 21, label: "HAS_VULNERABILITY" },
      ],
    ),
  );
  assert.deepEqual(out.nodes.map((n) => n.id), [1, 2, 3, 4, 5, 20]);
  assert.deepEqual(out.edges.slice(1), [
    { id: -1, start: 1, end: 20, label: "HAS_VULNERABILITY", fixedIn: "2", vexStatus: "affected" },
    { id: -2, start: 2, end: 20, label: "HAS_VULNERABILITY", fixedIn: "2", vexStatus: "affected" },
  ]);
});
