/**
 * helpers.mjs — shared test setup: build a temp sessions root from fixtures
 * in the real pi layout (<sessionsDir>/<slug>/<file>.jsonl).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures");

export function mkTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/**
 * Create a sessions root containing the given fixtures.
 * @param {string} root sessions dir to populate
 * @param {Array<{slug: string, file: string, fixture: string}>} specs
 */
export function buildSessionsRoot(root, specs) {
  for (const spec of specs) {
    const dir = path.join(root, spec.slug);
    fs.mkdirSync(dir, { recursive: true });
    fs.copyFileSync(path.join(FIXTURES, spec.fixture), path.join(dir, spec.file));
  }
  return root;
}

export const ALL_FIXTURES = [
  { slug: "--Users-test-proj-linear--", file: "2026-01-05T09-00-00_lin1111.jsonl", fixture: "linear.jsonl" },
  { slug: "--Users-test-proj-branched--", file: "2026-02-10T14-00-00_brn222.jsonl", fixture: "branched.jsonl" },
  { slug: "--Users-test-proj-compacted--", file: "2026-03-01T08-00-00_cmp333.jsonl", fixture: "compacted.jsonl" },
];

export const LEGACY_FIXTURES = [
  { slug: "--Users-test-proj-legacy-v1--", file: "2025-11-15T10-00-00_leg444.jsonl", fixture: "legacy-v1.jsonl" },
  { slug: "--Users-test-proj-legacy-v2--", file: "2025-12-20T12-00-00_leg555.jsonl", fixture: "legacy-v2.jsonl" },
];

export function readFixture(name) {
  return fs.readFileSync(path.join(FIXTURES, name), "utf8");
}

export function rmrf(p) {
  fs.rmSync(p, { recursive: true, force: true });
}
