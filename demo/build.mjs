// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Builds the public demo: a static copy of the UI with sample data, no server.
//
//   node demo/build.mjs        writes demo/dist/
//
// ui/ is only read. It is copied to demo/.build/, the files in demo/overlay/
// replace the modules that need a server, and Next.js exports the result.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const demo = import.meta.dirname;
const root = path.dirname(demo);
const ui = path.join(root, "ui");
const stage = path.join(demo, ".build");
const dist = path.join(demo, "dist");

if (!fs.existsSync(path.join(ui, "node_modules"))) {
  console.error("ui/node_modules is missing: run \"npm ci\" in ui/ first.");
  process.exit(1);
}

// 1. Copy ui/ (copy-on-write where the file system can). Env files stay out:
//    nothing of a local setup may end up in a public build.
fs.rmSync(stage, { recursive: true, force: true });
const SKIP = new Set([".next", "out", "tsconfig.tsbuildinfo", "next-env.d.ts", "pack-demo.sh"]);
fs.mkdirSync(stage);
for (const name of fs.readdirSync(ui)) {
  if (SKIP.has(name) || name.startsWith(".env")) continue;
  fs.cpSync(path.join(ui, name), path.join(stage, name), {
    recursive: true,
    verbatimSymlinks: true,
    mode: fs.constants.COPYFILE_FICLONE,
  });
}

// 2. Drop what only a server can run: sign-in, the MCP endpoint, background jobs.
for (const p of [
  "proxy.ts",
  "instrumentation.ts",
  "lib/mcp",
  "lib/auth/bearer.ts",
  "lib/auth/oidc.ts",
  "lib/auth/origin.ts",
  "lib/auth/page.ts",
  "app/api/mcp",
  "app/api/mcp-metadata",
  "app/api/auth/login",
  "app/api/auth/callback",
  "app/api/auth/logout",
]) {
  fs.rmSync(path.join(stage, p), { recursive: true, force: true });
}

// 3. Overlay. The original i18n client stays available to its wrapper.
fs.renameSync(path.join(stage, "lib/i18n/client.tsx"), path.join(stage, "lib/i18n/client.base.tsx"));
fs.cpSync(path.join(demo, "overlay"), stage, { recursive: true });

execFileSync(process.execPath, ["scripts/third-party-licenses.mjs"], { cwd: stage, stdio: "inherit" });

// 4. The API routes run in the browser: move them out of app/, where a static
//    export would reject them, and list them for the router (demo/router.ts).
fs.renameSync(path.join(stage, "app/api"), path.join(stage, "api"));
const routes = fs
  .readdirSync(path.join(stage, "api"), { recursive: true })
  .filter((f) => path.basename(f) === "route.ts")
  .map((f) => path.dirname(f).split(path.sep).join("/"))
  // Fixed segments before [params], as Next.js matches them.
  .sort((a, b) => Number(a.includes("[")) - Number(b.includes("[")) || a.localeCompare(b));
const mocks = fs
  .readdirSync(path.join(stage, "mock"))
  .filter((f) => f.endsWith(".json"))
  .map((f) => path.basename(f, ".json"));
fs.writeFileSync(
  path.join(stage, "demo/generated.ts"),
  `// Written by demo/build.mjs.
export const ROUTES: [string, () => Promise<unknown>][] = [
${routes.map((r) => `  [${JSON.stringify(r)}, () => import(${JSON.stringify(`@/api/${r}/route`)})],`).join("\n")}
];
export const MOCKS = new Set<string>(${JSON.stringify(mocks)});
export const BUILD = ${JSON.stringify(Date.now().toString(36))};
`,
);

// 5. Sample graphs become static files (minified); the tool catalog comes from
//    the hub's source, or from the committed copy when Go is not installed.
fs.mkdirSync(path.join(stage, "public/demo-data"));
for (const m of mocks) {
  const json = JSON.parse(fs.readFileSync(path.join(stage, "mock", `${m}.json`), "utf8"));
  fs.writeFileSync(path.join(stage, "public/demo-data", `${m}.json`), JSON.stringify(json));
}
const catalog = path.join(demo, "overlay/demo/tools-catalog.json");
try {
  const out = execFileSync("go", ["run", "../demo/catalog/main.go"], { cwd: path.join(root, "collector"), stdio: ["ignore", "pipe", "pipe"] });
  fs.writeFileSync(catalog, out);
  fs.copyFileSync(catalog, path.join(stage, "demo/tools-catalog.json"));
} catch (err) {
  console.warn(`Tool catalog not refreshed, using the committed copy (${String(err.message).split("\n")[0]})`);
}

// 6. Type-check and export. A type error here means that ui/ changed in a way
//    the overlay has to follow.
const tsconfig = JSON.parse(fs.readFileSync(path.join(stage, "tsconfig.json"), "utf8"));
tsconfig.compilerOptions.paths = { "@/app/api/*": ["./api/*"], ...tsconfig.compilerOptions.paths };
fs.writeFileSync(path.join(stage, "tsconfig.json"), JSON.stringify(tsconfig, null, 2));
execFileSync(process.execPath, ["node_modules/next/dist/bin/next", "build"], {
  cwd: stage,
  stdio: "inherit",
  env: { ...process.env, NEXT_TELEMETRY_DISABLED: "1" },
});

fs.rmSync(dist, { recursive: true, force: true });
fs.renameSync(path.join(stage, "out"), dist);
// deploy.sh only replaces directories that carry this file.
fs.writeFileSync(path.join(dist, ".itopsy-demo"), "Static Itopsy demo, written by demo/build.mjs. Deploys replace this directory.\n");
console.log(`\nDemo written to ${path.relative(process.cwd(), dist) || "."}`);
