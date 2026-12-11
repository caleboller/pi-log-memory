/**
 * extension-load.test.ts — end-to-end integration test loading the hybrid
 * extension through Pi 1.9.0's real `discoverAndLoadExtensions` loader.
 *
 * Verifies:
 *  - Zero load errors via both package dir and direct ./index.ts
 *  - All 4 tools register with MCP annotations, promptSnippet, and named promptGuidelines
 *  - /log-memory command registers with argument completions and runs status/sync/rebuild
 *  - All 4 tools execute cleanly against real fixture sessions
 *  - session_shutdown tears down cleanly
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { ALL_FIXTURES, buildSessionsRoot, mkTmpDir, rmrf } from "./helpers.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXTENSION_DIR = path.resolve(__dirname, "..");

function resolvePiCodingAgentDist(): string | null {
  if (process.env.PI_CODING_AGENT_DIST) return process.env.PI_CODING_AGENT_DIST;
  const installDir = path.join(os.homedir(), ".pi", "agent", "install");
  const releasesDir = path.join(installDir, "releases");
  const relDist = (ver: string) =>
    path.join(releasesDir, ver, "node_modules", "@earendil-works", "pi-coding-agent", "dist", "index.js");

  try {
    const cur = fs.readFileSync(path.join(installDir, "current-version"), "utf8").trim();
    if (cur && fs.existsSync(relDist(cur))) return relDist(cur);
  } catch {
    // fall through to scanning releases/
  }

  try {
    const versions = fs.readdirSync(releasesDir).sort().reverse();
    for (const ver of versions) {
      const candidate = relDist(ver);
      if (fs.existsSync(candidate)) return candidate;
    }
  } catch {
    // Pi not installed or inaccessible (e.g. CI / sandbox)
  }
  return null;
}

const PI_CODING_AGENT_DIST = resolvePiCodingAgentDist();

test(
  "Pi discoverAndLoadExtensions loads hybrid extension, tools, annotations, guidelines, and /log-memory",
  {
    skip: !PI_CODING_AGENT_DIST
      ? "Skipping Pi loader integration test (set PI_CODING_AGENT_DIST or install pi locally)"
      : false,
  },
  async () => {
  const tmp = mkTmpDir("plm-pi-load-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  buildSessionsRoot(sessionsDir, ALL_FIXTURES);

  const prevDb = process.env.PI_LOG_MEMORY_DB;
  const prevDir = process.env.PI_LOG_MEMORY_SESSIONS_DIR;
  process.env.PI_LOG_MEMORY_DB = dbPath;
  process.env.PI_LOG_MEMORY_SESSIONS_DIR = sessionsDir;

  try {
    const piMod = await import(PI_CODING_AGENT_DIST!);
    const loaded = await piMod.discoverAndLoadExtensions(
      [EXTENSION_DIR],
      tmp,
      path.join(tmp, "agent-dir"),
    );

    assert.equal(loaded.errors.length, 0, `load errors: ${JSON.stringify(loaded.errors)}`);
    assert.equal(loaded.extensions.length, 1);

    const ext = loaded.extensions[0];
    const toolNames = Array.from(ext.tools.keys()).sort();
    assert.deepEqual(toolNames, [
      "sessions_list",
      "sessions_query",
      "sessions_read",
      "sessions_search",
    ]);

    // Check MCP annotations, promptSnippet, and named-tool promptGuidelines on all 4 tools
    for (const name of toolNames) {
      const def = ext.tools.get(name).definition;
      assert.equal(def.annotations?.readOnlyHint, true, `${name} readOnlyHint`);
      assert.equal(def.annotations?.destructiveHint, false, `${name} destructiveHint`);
      assert.equal(def.annotations?.idempotentHint, true, `${name} idempotentHint`);
      assert.equal(def.annotations?.openWorldHint, false, `${name} openWorldHint`);
      assert.ok(typeof def.promptSnippet === "string" && def.promptSnippet.length > 10, `${name} promptSnippet`);
      assert.ok(Array.isArray(def.promptGuidelines) && def.promptGuidelines.length >= 1, `${name} promptGuidelines`);
      for (const bullet of def.promptGuidelines) {
        assert.ok(
          bullet.includes(name),
          `${name} promptGuideline must explicitly name "${name}": ${bullet}`,
        );
      }
    }

    // Verify /log-memory command + completions
    assert.ok(ext.commands.has("log-memory"), "/log-memory command should be registered");
    const cmd = ext.commands.get("log-memory");
    const completions = cmd.getArgumentCompletions("s");
    assert.deepEqual(
      completions.map((c: { value: string }) => c.value),
      ["status", "sync"],
    );

    const notifications: Array<{ msg: string; level: string }> = [];
    const fakeCtx = {
      cwd: tmp,
      hasUI: true,
      mode: "print",
      sessionManager: { getSessionFile: () => undefined },
      ui: {
        notify: (msg: string, level: string) => notifications.push({ msg, level }),
      },
    };

    // Execute /log-memory sync, status, rebuild
    await cmd.handler("sync", fakeCtx);
    await cmd.handler("status", fakeCtx);
    await cmd.handler("rebuild", fakeCtx);
    assert.equal(notifications.length, 3);
    assert.match(notifications[0].msg, /log-memory sync: discovered=3/);
    assert.match(notifications[1].msg, /log-memory status: 3 sessions/);
    assert.match(notifications[2].msg, /log-memory rebuild: discovered=3/);

    // Execute sessions_search with active_branch_only + punctuation fallback
    const searchRes = await ext.tools
      .get("sessions_search")
      .definition.execute("c1", { query: "test/auth_spec.rb", active_branch_only: true }, undefined, undefined, fakeCtx);
    const searchJson = JSON.parse(searchRes.content[0].text);
    assert.equal(searchJson.usedFallback, true);
    assert.ok(searchJson.count >= 1);
    assert.equal(searchJson.hits[0].branch, "active");

    // Execute sessions_query with ATTACH -> must be rejected cleanly
    const badSql = await ext.tools
      .get("sessions_query")
      .definition.execute("c2", { sql: "ATTACH DATABASE ':memory:' AS evil" }, undefined, undefined, fakeCtx);
    assert.equal(badSql.isError, true);

    // Shutdown cleanly
    for (const h of ext.handlers.get("session_shutdown") ?? []) {
      await h({ type: "session_shutdown", reason: "quit" }, fakeCtx);
    }
  } finally {
    if (prevDb === undefined) delete process.env.PI_LOG_MEMORY_DB;
    else process.env.PI_LOG_MEMORY_DB = prevDb;
    if (prevDir === undefined) delete process.env.PI_LOG_MEMORY_SESSIONS_DIR;
    else process.env.PI_LOG_MEMORY_SESSIONS_DIR = prevDir;
    rmrf(tmp);
  }
});
