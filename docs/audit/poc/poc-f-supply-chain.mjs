/**
 * PoC F — Domain F: Dependency & Supply-Chain Verification.
 *
 * Verifies:
 *  F.1 package.json has zero dependencies/devDependencies/peerDependencies/optionalDependencies
 *      and no lifecycle install scripts (preinstall/install/postinstall/prepare/prepublish*).
 *  F.2 Every static/dynamic import and require in index.ts and src/*.ts resolves
 *      exclusively to Node built-ins (node:*), local relative modules (./*), or
 *      pi-hosted packages (typebox, type-only @earendil-works/pi-coding-agent).
 *  F.3 Inspects node_modules/ inside hybrid/ to verify what is present.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const HYBRID_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const pkgPath = path.join(HYBRID_DIR, "package.json");
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));

console.log("=== F.1 package.json Audit ===");
const depFields = ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "bundledDependencies"];
let anyDeps = false;
for (const f of depFields) {
  const val = pkg[f];
  const count = val ? Object.keys(val).length : 0;
  if (count > 0) anyDeps = true;
  console.log(`  ${f}: ${count === 0 ? "absent/empty" : JSON.stringify(val)}`);
}

const lifecycleScripts = ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack"];
const scripts = pkg.scripts ?? {};
const dangerousScripts = lifecycleScripts.filter((k) => k in scripts);
console.log(`  scripts: ${JSON.stringify(scripts)}`);
console.log(`  lifecycle install/prepare scripts: ${dangerousScripts.length === 0 ? "NONE" : JSON.stringify(dangerousScripts)}`);
console.log(`  lockfile present (package-lock.json / yarn.lock / pnpm-lock.yaml): ${
  ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"].some((f) => fs.existsSync(path.join(HYBRID_DIR, f)))
}`);

console.log("\n=== F.2 Runtime Import / Require Audit (index.ts + src/*.ts) ===");
const files = [
  path.join(HYBRID_DIR, "index.ts"),
  ...fs
    .readdirSync(path.join(HYBRID_DIR, "src"))
    .filter((f) => f.endsWith(".ts"))
    .sort()
    .map((f) => path.join(HYBRID_DIR, "src", f)),
];

const importRe = /^\s*import\s+(type\s+)?[\s\S]*?from\s+["']([^"']+)["']/gm;
const sideEffectImportRe = /^\s*import\s+["']([^"']+)["']/gm;
const dynamicImportRe = /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g;
const requireRe = /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g;

const unexpected = [];
for (const f of files) {
  const src = fs.readFileSync(f, "utf8");
  const rel = path.relative(HYBRID_DIR, f);
  const found = [];

  for (const m of src.matchAll(importRe)) {
    found.push({ kind: m[1] ? "import-type" : "import", spec: m[2] });
  }
  for (const m of src.matchAll(sideEffectImportRe)) {
    found.push({ kind: "side-effect-import", spec: m[1] });
  }
  for (const m of src.matchAll(dynamicImportRe)) {
    found.push({ kind: "dynamic-import", spec: m[1] });
  }
  for (const m of src.matchAll(requireRe)) {
    found.push({ kind: "require", spec: m[1] });
  }

  for (const item of found) {
    const allowed =
      item.spec.startsWith("node:") ||
      item.spec.startsWith("./") ||
      item.spec.startsWith("../") ||
      item.spec === "typebox" ||
      (item.spec === "@earendil-works/pi-coding-agent" && item.kind === "import-type");
    if (!allowed) unexpected.push({ file: rel, ...item });
    console.log(`  [${allowed ? "OK" : "UNEXPECTED"}] ${rel}: ${item.kind} "${item.spec}"`);
  }
}

console.log("\n=== F.3 node_modules Inspection ===");
const nmDir = path.join(HYBRID_DIR, "node_modules");
if (fs.existsSync(nmDir)) {
  for (const entry of fs.readdirSync(nmDir)) {
    const full = path.join(nmDir, entry);
    const lst = fs.lstatSync(full);
    console.log(
      `  node_modules/${entry}: isSymlink=${lst.isSymbolicLink()}${lst.isSymbolicLink() ? ` -> ${fs.readlinkSync(full)}` : ""}`,
    );
  }
} else {
  console.log("  node_modules/: absent");
}

console.log(`\nSummary F: deps=${anyDeps ? "PRESENT" : "ZERO"}, lifecycleScripts=${dangerousScripts.length}, unexpectedImports=${unexpected.length}`);
