// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Collects the license texts of the npm packages the UI ships with into
// public/licenses/third-party.txt. Runs before "npm run build".
import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const LICENSE_FILE = /^(licen[sc]e|copying|notice)([.-].*)?$/i;

/** License files of a package. Next.js bundles more packages in dist/compiled. */
function licenseFiles(dir) {
  const files = fs
    .readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isFile() && LICENSE_FILE.test(e.name))
    .map((e) => path.join(dir, e.name));
  const compiled = path.join(dir, "dist/compiled");
  if (fs.existsSync(compiled)) {
    for (const f of fs.readdirSync(compiled, { recursive: true })) {
      if (LICENSE_FILE.test(path.basename(f)) && fs.statSync(path.join(compiled, f)).isFile()) files.push(path.join(compiled, f));
    }
  }
  return files.sort();
}

const lock = JSON.parse(fs.readFileSync(path.join(root, "package-lock.json"), "utf8"));
const sections = [];
for (const [dir, info] of Object.entries(lock.packages)) {
  // Optional packages of other platforms are in the lock file but not installed.
  if (!dir || info.dev || !fs.existsSync(path.join(root, dir, "package.json"))) continue;
  const pkg = JSON.parse(fs.readFileSync(path.join(root, dir, "package.json"), "utf8"));
  const texts = licenseFiles(path.join(root, dir)).map(
    (f) => `--- ${path.relative(path.join(root, dir), f)}\n\n${fs.readFileSync(f, "utf8").trim()}\n`,
  );
  const license = typeof pkg.license === "string" ? pkg.license : (info.license ?? "see package");
  sections.push(`${"=".repeat(78)}\n${pkg.name} ${pkg.version} (${license})\n\n${texts.join("\n") || "The package contains no license file.\n"}`);
}
if (!sections.length) throw new Error("no installed packages found: run npm ci first");

const out = path.join(root, "public/licenses/third-party.txt");
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, `Third-party packages in the Itopsy UI, with their licenses.\n\n${sections.join("\n")}`);
console.log(`${sections.length} packages written to ${path.relative(root, out)}`);
