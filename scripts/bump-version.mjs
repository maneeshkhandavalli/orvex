#!/usr/bin/env node
// Set the Orvex version everywhere the release workflow checks it, in one step:
//
//   node scripts/bump-version.mjs 0.2.0
//
// Updates package.json, package-lock.json, src-tauri/tauri.conf.json,
// Cargo.toml ([workspace.package]) and the workspace crates in Cargo.lock
// (CI builds with --locked, so the lockfile must match), then creates
// docs/release-notes/v<version>.md from the template if it doesn't exist.
// Formatting is preserved: only the version strings change.
import { existsSync, readFileSync, writeFileSync, copyFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const version = process.argv[2];
if (!version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error("usage: node scripts/bump-version.mjs <major.minor.patch[-pre]>");
  process.exit(1);
}

const path = (p) => join(root, p);
const read = (p) => readFileSync(path(p), "utf8");
function edit(p, fn) {
  const before = read(p);
  const after = fn(before);
  if (after === before) throw new Error(`${p}: version not found or already ${version}`);
  writeFileSync(path(p), after);
  console.log(`updated ${p}`);
}
// Replace the first `"version": "..."` in a JSON document, keeping its layout.
const firstJsonVersion = (s) => s.replace(/("version"\s*:\s*")[^"]+(")/, `$1${version}$2`);

edit("package.json", firstJsonVersion);
edit("src-tauri/tauri.conf.json", firstJsonVersion);
edit("package-lock.json", (s) => {
  const lock = JSON.parse(s);
  lock.version = version;
  if (lock.packages?.[""]) lock.packages[""].version = version;
  return JSON.stringify(lock, null, 2) + "\n";
});
edit("Cargo.toml", (s) =>
  s.replace(/(\[workspace\.package\][^[]*?\r?\nversion\s*=\s*")[^"]+(")/, `$1${version}$2`),
);
edit("Cargo.lock", (s) =>
  s.replace(
    /(\[\[package\]\]\r?\nname = "(?:orvex|orvex-core)"\r?\nversion = ")[^"]+(")/g,
    `$1${version}$2`,
  ),
);

const notes = `docs/release-notes/v${version}.md`;
if (existsSync(path(notes))) {
  console.log(`kept existing ${notes}`);
} else {
  copyFileSync(path("docs/release-notes/TEMPLATE.md"), path(notes));
  console.log(`created ${notes} from the template; fill it in (the release fails while it says TODO)`);
}
console.log(`\nNext: review the diff, commit "Release v${version}", open a PR, then follow docs/RELEASING.md.`);
