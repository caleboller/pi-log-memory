/**
 * hybrid-features.test.ts — tests for every feature ported from Parent B (neon)
 * onto Parent A (qwen4) in the hybrid merge:
 *   1. Branch semantics (is_on_active_branch, active_branch_only, abandoned
 *      annotation, branch-event-only recompute, multi-root)
 *   2. Legacy v1/v2 session handling (synthetic v1 IDs, hookMessage -> custom,
 *      timestamp fallback, redacted thinking skip)
 *   3. Multi-layer SQL hardening (lexer, ATTACH/PRAGMA, CTE writes, REPLACE
 *      bypass fix, allowExtension:false, query_only=ON, trusted_schema=OFF,
 *      column-producing check, parameterized binds)
 *   4. FTS5 operators + raw punctuation fallback
 *   5. MCP tool annotations + promptSnippet + named-tool promptGuidelines
 *   6. /log-memory operator command (status | sync | rebuild + completions)
 *      and schema version upgrade handling
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { parseLine } from "../src/parse.ts";
import { validateReadonlySql, runReadonlyQuery } from "../src/query.ts";
import {
  LogIndex,
  buildFallbackFtsQuery,
  openHardenedReadOnlyDb,
} from "../src/indexer.ts";
import {
  READ_ONLY_ANNOTATIONS,
  createToolHandlers,
  handleLogMemoryCommand,
} from "../src/tools.ts";
import { SCHEMA_VERSION } from "../src/schema.ts";
import {
  ALL_FIXTURES,
  LEGACY_FIXTURES,
  buildSessionsRoot,
  mkTmpDir,
  rmrf,
} from "./helpers.mjs";

function setup(specs = ALL_FIXTURES) {
  const tmp = mkTmpDir("plm-hybrid-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  buildSessionsRoot(sessionsDir, specs);
  const index = new LogIndex({ dbPath, sessionsDir });
  return { tmp, sessionsDir, dbPath, index };
}

// ===========================================================================
// 1. Branch semantics
// ===========================================================================

test("branch semantics: is_on_active_branch, branch_count, and abandoned annotation", () => {
  const { index, tmp } = setup();
  try {
    const summary = index.syncAll();
    assert.equal(summary.errors.length, 0);
    // Only branched.jsonl had a branch event (linear & compacted are linear).
    assert.equal(summary.treeRecomputes, 1);
    assert.ok(summary.turnsAdded > 0);

    const sessions = index.listSessions({});
    const linear = sessions.find((s) => s.id.startsWith("1111"))!;
    const branched = sessions.find((s) => s.id.startsWith("2222"))!;
    assert.equal(linear.branchCount, 1);
    assert.equal(linear.activeLeafId, "l0000008");
    assert.ok(branched.branchCount >= 2, `expected branchCount >= 2, got ${branched.branchCount}`);
    assert.equal(branched.activeLeafId, "b0000009");

    // Default search returns both active and abandoned branches, clearly annotated.
    const abandonedHits = index.search({ query: "route-based" });
    assert.ok(abandonedHits.length >= 1);
    assert.ok(abandonedHits.every((h) => h.isOnActiveBranch === false && h.branch === "abandoned"));

    const activeHits = index.search({ query: "vendor-only" });
    assert.ok(activeHits.length >= 1);
    assert.ok(activeHits.every((h) => h.isOnActiveBranch === true && h.branch === "active"));

    // active_branch_only=true excludes abandoned branch hits.
    const filteredAbandoned = index.search({ query: "route-based", activeBranchOnly: true });
    assert.equal(filteredAbandoned.length, 0);

    const filteredActive = index.search({ query: "vendor-only", activeBranchOnly: true });
    assert.ok(filteredActive.length >= 1);
    assert.ok(filteredActive.every((h) => h.isOnActiveBranch === true));

    // Mixed query: "webpack" appears in root (active) and branch_summary (abandoned).
    const allWebpack = index.search({ query: "webpack" });
    assert.ok(allWebpack.some((h) => h.branch === "active"));
    assert.ok(allWebpack.some((h) => h.branch === "abandoned"));
    const activeWebpack = index.search({ query: "webpack", activeBranchOnly: true });
    assert.ok(activeWebpack.length >= 1);
    assert.ok(activeWebpack.every((h) => h.branch === "active"));
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("branch semantics: branch-event-only recompute on linear append vs branch switch vs multi-root", () => {
  const { index, sessionsDir, tmp } = setup();
  try {
    index.syncAll();
    const branchedFile = path.join(
      sessionsDir,
      "--Users-test-proj-branched--",
      "2026-02-10T14-00-00_brn222.jsonl",
    );

    // 1. Linear append extending current active leaf (b0000009): must NOT trigger recompute.
    fs.appendFileSync(
      branchedFile,
      JSON.stringify({
        type: "message",
        id: "b0000010",
        parentId: "b0000009",
        timestamp: "2026-02-10T14:05:00.000Z",
        message: { role: "user", content: "Linear continuation on branch 2.", timestamp: 1770732300000 },
      }) + "\n",
    );
    const linearSync = index.syncAll();
    assert.equal(linearSync.treeRecomputes, 0, "linear append should not recompute tree flags");
    assert.equal(linearSync.turnsAdded, 1);

    const hitLinear = index.search({ query: "continuation", activeBranchOnly: true });
    assert.equal(hitLinear.length, 1);
    assert.equal(hitLinear[0].branch, "active");

    // 2. Branch switch back onto Branch 1 (parentId = b0000004 != b0000010): MUST trigger recompute.
    fs.appendFileSync(
      branchedFile,
      JSON.stringify({
        type: "message",
        id: "b0000011",
        parentId: "b0000004",
        timestamp: "2026-02-10T14:06:00.000Z",
        message: { role: "user", content: "Returning to branch 1 route splitting!", timestamp: 1770732360000 },
      }) + "\n",
    );
    const branchSync = index.syncAll();
    assert.equal(branchSync.treeRecomputes, 1, "branch switch must trigger tree recompute");

    // Now Branch 1 ("route-based") is active and Branch 2 ("continuation") is abandoned!
    const routeActive = index.search({ query: "route-based", activeBranchOnly: true });
    assert.ok(routeActive.length >= 2);
    const oldBranch2 = index.search({ query: "continuation" });
    assert.equal(oldBranch2.length, 1);
    assert.equal(oldBranch2[0].branch, "abandoned");
    assert.equal(index.search({ query: "continuation", activeBranchOnly: true }).length, 0);

    // 3. Multi-root branch (parentId: null after existing leaf): triggers recompute.
    fs.appendFileSync(
      branchedFile,
      JSON.stringify({
        type: "message",
        id: "b0000012",
        parentId: null,
        timestamp: "2026-02-10T14:07:00.000Z",
        message: { role: "user", content: "Brand new root conversation tree.", timestamp: 1770732420000 },
      }) + "\n",
    );
    const rootSync = index.syncAll();
    assert.equal(rootSync.treeRecomputes, 1);
    const newRootHits = index.search({ query: "Brand new root", activeBranchOnly: true });
    assert.equal(newRootHits.length, 1);
    assert.equal(index.search({ query: "route-based", activeBranchOnly: true }).length, 0);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("branch semantics: sessions_read supports activeBranchOnly and annotates verbatim lines", () => {
  const { index, tmp } = setup();
  try {
    index.syncAll();
    const allWin = index.readWindow({
      sessionId: "22222222-2222-4222-8222-222222222222",
      fromSeq: 1,
      toSeq: 9,
    });
    assert.equal(allWin.lines.length, 9);
    assert.ok(allWin.lines.some((l) => l.branch === "abandoned"));
    assert.ok(allWin.lines.some((l) => l.branch === "active"));

    const activeWin = index.readWindow({
      sessionId: "22222222-2222-4222-8222-222222222222",
      fromSeq: 1,
      toSeq: 9,
      activeBranchOnly: true,
    });
    assert.equal(activeWin.lines.length, 6);
    assert.ok(activeWin.lines.every((l) => l.isOnActiveBranch && l.branch === "active"));
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("schema_info documents branch columns for sessions_query discoverability", () => {
  const { index, tmp } = setup();
  try {
    index.syncAll();
    const res = index.query(
      "SELECT table_name, column_name FROM schema_info WHERE column_name IN ('is_on_active_branch', 'branch_count', 'active_leaf_id') ORDER BY column_name",
    );
    assert.equal(res.ok, true);
    assert.deepEqual(
      res.rows.map((r) => `${r.table_name}.${r.column_name}`),
      ["sessions.active_leaf_id", "sessions.branch_count", "turns.is_on_active_branch"],
    );
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 2. Legacy v1 / v2 session handling
// ===========================================================================

test("parseLine: legacy v1 synthetic IDs, parent chaining, timestamp fallback, v2 hookMessage, redacted thinking", () => {
  // v1 header without version defaults to 1
  const hdr = parseLine(JSON.stringify({ type: "session", id: "v1-sess", cwd: "/old" }));
  assert.equal(hdr.ok, true);
  assert.equal(hdr.header?.version, 1);

  // v1 entries without id/parentId/entry.timestamp
  const m1 = parseLine(
    JSON.stringify({
      type: "message",
      message: { role: "user", content: "first v1", timestamp: 1763200801000 },
    }),
    { seq: 1, prevEntryId: null },
  );
  assert.equal(m1.entryId, "v1-1");
  assert.equal(m1.parentId, null);
  assert.equal(m1.ts, new Date(1763200801000).toISOString());

  const m2 = parseLine(
    JSON.stringify({
      type: "message",
      message: { role: "assistant", content: [{ type: "text", text: "second v1" }], timestamp: 1763200805000 },
    }),
    { seq: 2, prevEntryId: m1.entryId },
  );
  assert.equal(m2.entryId, "v1-2");
  assert.equal(m2.parentId, "v1-1");

  // v2 hookMessage -> custom
  const hook = parseLine(
    JSON.stringify({
      type: "message",
      id: "h1",
      parentId: null,
      timestamp: "2025-12-20T12:00:02.000Z",
      message: { role: "hookMessage", content: "hook payload", timestamp: 1 },
    }),
  );
  assert.equal(hook.ok, true);
  assert.equal(hook.role, "custom");
  assert.equal(hook.content, "hook payload");
  assert.equal(hook.searchable, true);

  // Redacted thinking blocks are skipped (never leak opaque payload)
  const redacted = parseLine(
    JSON.stringify({
      type: "message",
      id: "r1",
      parentId: null,
      timestamp: "2026-01-01T00:00:00.000Z",
      message: {
        role: "assistant",
        content: [
          { type: "thinking", thinking: "secret-hidden", redacted: true, thinkingSignature: "enc" },
          { type: "text", text: "visible reply" },
        ],
        timestamp: 1,
      },
    }),
  );
  assert.equal(redacted.content, "visible reply");
  assert.doesNotMatch(redacted.content, /secret-hidden/);
});

test("indexer: legacy v1 and v2 session fixtures index cleanly and survive incremental appends", () => {
  const { index, sessionsDir, tmp } = setup(LEGACY_FIXTURES);
  try {
    const summary = index.syncAll();
    assert.equal(summary.discovered, 2);
    assert.equal(summary.errors.length, 0);
    assert.equal(summary.treeRecomputes, 0);

    const sessions = index.listSessions({});
    const v1 = sessions.find((s) => s.id === "44444444-4444-4444-8444-444444444444")!;
    const v2 = sessions.find((s) => s.id === "55555555-5555-4555-8555-555555555555")!;
    assert.ok(v1);
    assert.ok(v2);
    assert.equal(v1.version, 1);
    assert.equal(v1.branchCount, 1);
    assert.equal(v1.activeLeafId, "v1-3");
    assert.equal(v2.version, 2);
    assert.equal(v2.branchCount, 1);

    // Check v1 synthetic IDs and sequential parent links
    const v1Turns = index.query(
      "SELECT seq, entry_id, parent_id, is_on_active_branch FROM turns WHERE session_id = ? ORDER BY seq",
      20,
      [v1.id],
    );
    assert.equal(v1Turns.ok, true);
    assert.deepEqual(
      v1Turns.rows.map((r) => [r.seq, r.entry_id, r.parent_id, r.is_on_active_branch]),
      [
        [1, "v1-1", null, 1],
        [2, "v1-2", "v1-1", 1],
        [3, "v1-3", "v1-2", 1],
      ],
    );

    // Append a 4th line to v1: synthetic ID chains cleanly to v1-3 with 0 tree recomputes!
    const v1File = path.join(
      sessionsDir,
      "--Users-test-proj-legacy-v1--",
      "2025-11-15T10-00-00_leg444.jsonl",
    );
    fs.appendFileSync(
      v1File,
      JSON.stringify({
        type: "message",
        message: { role: "assistant", content: [{ type: "text", text: "Hoare partition implemented." }], timestamp: 1763200900000 },
      }) + "\n",
    );
    const appendSum = index.syncAll();
    assert.equal(appendSum.treeRecomputes, 0);
    const v1Turn4 = index.query(
      "SELECT entry_id, parent_id, is_on_active_branch FROM turns WHERE session_id = ? AND seq = 4",
      5,
      [v1.id],
    );
    assert.deepEqual(v1Turn4.rows[0], { entry_id: "v1-4", parent_id: "v1-3", is_on_active_branch: 1 });

    // Check v2 hookMessage normalized to role='custom' in index, verbatim preserved in readWindow
    const v2Role = index.query(
      "SELECT role, content_text FROM turns WHERE session_id = ? AND entry_id = 'v2000002'",
      5,
      [v2.id],
    );
    assert.equal(v2Role.rows[0].role, "custom");
    assert.match(String(v2Role.rows[0].content_text), /release-guard/);

    const hookHits = index.search({ query: "release-guard" });
    assert.ok(hookHits.length >= 1);
    assert.ok(hookHits.some((h) => h.entryId === "v2000002" && h.role === "custom"));

    const v2Verbatim = index.readWindow({ sessionId: v2.id, fromSeq: 2, toSeq: 2 });
    assert.match(v2Verbatim.lines[0].verbatim, /"role":"hookMessage"/);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 3. Multi-layer SQL hardening (ATTACH / PRAGMA / lexer / engine / columns)
// ===========================================================================

test("SQL hardening: lexer blocks ATTACH, PRAGMA, CTE writes, REPLACE bypass, EXPLAIN DML, unterminated inputs", () => {
  const blocked = [
    "ATTACH DATABASE ':memory:' AS evil",
    "ATTACH DATABASE '/tmp/other.sqlite' AS other",
    "/* sneaky */ ATTACH DATABASE ':memory:' AS evil",
    "DETACH DATABASE main",
    "PRAGMA query_only = OFF",
    "PRAGMA trusted_schema = ON",
    "PRAGMA table_info(sessions)",
    "WITH x AS (SELECT 1) DELETE FROM sessions",
    "WITH x AS (SELECT 1) UPDATE sessions SET name = 'pwn'",
    "WITH x AS (SELECT replace('a','b','c')) REPLACE INTO sessions (id) VALUES ('x')",
    "EXPLAIN DELETE FROM sessions",
    "EXPLAIN QUERY PLAN DROP TABLE sessions",
    "SELECT load_extension('/tmp/evil.so')",
    "SELECT 1; ATTACH DATABASE ':memory:' AS evil",
    "SELECT 'unterminated",
    "/* unterminated comment SELECT 1",
    "SELECT `unterminated FROM sessions",
    "SELECT [unterminated FROM sessions",
  ];

  for (const sql of blocked) {
    const v = validateReadonlySql(sql);
    assert.equal(v.ok, false, `expected BLOCKED: ${sql}`);
  }

  // Valid queries including backticks, brackets, scalar replace(), VALUES, EXPLAIN QUERY PLAN SELECT
  for (const sql of [
    "SELECT [id], `name`, replace(name, 'a', 'b') FROM sessions",
    "EXPLAIN QUERY PLAN SELECT * FROM turns WHERE is_on_active_branch = 1",
    "VALUES (1, 'ATTACH DATABASE')",
  ]) {
    const v = validateReadonlySql(sql);
    assert.equal(v.ok, true, `expected ALLOWED: ${sql} (got ${!v.ok ? v.reason : ""})`);
  }
});

test("SQL hardening: hardened readOnly connection enforces query_only=ON, trusted_schema=OFF, allowExtension=false", () => {
  const { index, dbPath, tmp } = setup();
  try {
    index.syncAll();

    // Test directly against the hardened connection builder
    const ro = openHardenedReadOnlyDb(dbPath);
    try {
      const qo = ro.prepare("PRAGMA query_only").get() as { query_only: number };
      assert.equal(Number(qo.query_only), 1, "PRAGMA query_only must be ON");

      const ts = ro.prepare("PRAGMA trusted_schema").get() as { trusted_schema: number };
      assert.equal(Number(ts.trusted_schema), 0, "PRAGMA trusted_schema must be OFF");

      // Extension loading blocked at both JS API and SQL level
      assert.throws(() => ro.loadExtension("/tmp/nonexistent.so"), /not allowed|extension/i);
      assert.throws(
        () => ro.prepare("SELECT load_extension('/tmp/nonexistent.so')").all(),
        /not authorized/i,
      );

      // Writes blocked at engine level
      assert.throws(() => ro.exec("INSERT INTO sessions (id, file_path) VALUES ('x','/x')"), /readonly|read-only/i);

      // Verify empirically that ATTACH and PRAGMA query_only=OFF return 0 columns
      // (Layer 3 defense in runReadonlyQuery blocks columnless statements before stepping)
      assert.equal(ro.prepare("ATTACH DATABASE ':memory:' AS test_probe").columns().length, 0);
      assert.equal(ro.prepare("PRAGMA query_only = OFF").columns().length, 0);
    } finally {
      ro.close();
    }

    // End-to-end via LogIndex.query(): ATTACH, PRAGMA, load_extension all rejected cleanly
    for (const sql of [
      "ATTACH DATABASE ':memory:' AS evil",
      "PRAGMA query_only = OFF",
      "SELECT load_extension('/tmp/evil.so')",
      "WITH x AS (SELECT 1) DELETE FROM turns",
    ]) {
      const res = index.query(sql);
      assert.equal(res.ok, false, `LogIndex.query must reject: ${sql}`);
    }

    // Parameterized queries work safely
    const paramRes = index.query(
      "SELECT id, name FROM sessions WHERE version = ? AND branch_count >= ?",
      10,
      [3, 2],
    );
    assert.equal(paramRes.ok, true);
    assert.equal(paramRes.rows.length, 1);
    assert.equal(paramRes.rows[0].id, "22222222-2222-4222-8222-222222222222");
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 4. FTS5 operators + raw punctuation fallback
// ===========================================================================

test("FTS punctuation fallback: FTS5 operators work directly AND raw punctuation falls back safely", () => {
  const { index, tmp } = setup([...ALL_FIXTURES, ...LEGACY_FIXTURES]);
  try {
    index.syncAll();

    // Real FTS5 OR & prefix* queries work directly without fallback!
    const orRes = index.searchDetailed({ query: '"Blue Bottle" OR zebrafish' });
    assert.equal(orRes.usedFallback, false);
    assert.ok(orRes.hits.length >= 2);

    const prefixRes = index.searchDetailed({ query: "compact*" });
    assert.equal(prefixRes.usedFallback, false);
    assert.ok(prefixRes.hits.length >= 1);

    // Raw file paths, colons, hyphens, unbalanced quotes trigger fallback cleanly
    const pathRes = index.searchDetailed({ query: "test/auth_spec.rb" });
    assert.equal(pathRes.usedFallback, true);
    assert.ok(pathRes.hits.length >= 1);

    const colonRes = index.searchDetailed({ query: "src/sort.ts:42" });
    assert.equal(colonRes.usedFallback, true);
    assert.ok(colonRes.hits.length >= 1);

    const hyphenRes = index.searchDetailed({ query: "route-based" });
    assert.equal(hyphenRes.usedFallback, true);
    assert.ok(hyphenRes.hits.length >= 1);

    const unbalancedRes = index.searchDetailed({ query: 'unbalanced "zebrafish' });
    assert.equal(unbalancedRes.usedFallback, true);
    assert.equal(unbalancedRes.effectiveQuery, '"unbalanced" "zebrafish"');

    // Leading wildcard (*foo*) triggers SQLite FTS5 "unknown special query" -> falls back cleanly
    const starRes = index.searchDetailed({ query: "*zebrafish*" });
    assert.equal(starRes.usedFallback, true);
    assert.ok(starRes.hits.length >= 1);

    // Pure punctuation returns empty cleanly without throwing
    const junkRes = index.searchDetailed({ query: "*** ::: ()" });
    assert.equal(junkRes.usedFallback, true);
    assert.deepEqual(junkRes.hits, []);

    assert.equal(buildFallbackFtsQuery("foo/bar:baz (test)"), '"foo/bar" "baz" "test"');
    assert.equal(buildFallbackFtsQuery("***"), null);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 5. MCP tool annotations, promptSnippet, promptGuidelines, and /log-memory
// ===========================================================================

test("tools: MCP annotations, promptGuidelines, active_branch_only, and /log-memory operator command", async () => {
  const { index, tmp } = setup();
  try {
    // Verify pure /log-memory command handler: status, sync, rebuild, unknown
    const statusBefore = await handleLogMemoryCommand(index, "status");
    assert.equal(statusBefore.level, "info");
    assert.match(statusBefore.message, /0 sessions/);

    const syncRes = await handleLogMemoryCommand(index, "sync");
    assert.equal(syncRes.level, "info");
    assert.match(syncRes.message, /discovered=3/);
    assert.match(syncRes.message, /\+\d+ turns/);

    const statusAfter = await handleLogMemoryCommand(index, "");
    assert.equal(statusAfter.level, "info");
    assert.match(statusAfter.message, /3 sessions/);

    const rebuildRes = await handleLogMemoryCommand(index, "rebuild");
    assert.equal(rebuildRes.level, "info");
    assert.match(rebuildRes.message, /log-memory rebuild: discovered=3, rebuilt=3/);

    const badCmd = await handleLogMemoryCommand(index, "bogus");
    assert.equal(badCmd.level, "warning");
    assert.match(badCmd.message, /Unknown \/log-memory subcommand/);

    // Verify sessions_search tool handler exposes active_branch_only + fallback metadata
    const handlers = createToolHandlers(index);
    const searchAll = await handlers.sessions_search({ query: "route-based" });
    const parsedAll = JSON.parse(searchAll.content[0].text);
    assert.equal(parsedAll.usedFallback, true);
    assert.ok(parsedAll.count >= 1);
    assert.equal(parsedAll.hits[0].branch, "abandoned");

    const searchActive = await handlers.sessions_search({
      query: "route-based",
      active_branch_only: true,
    });
    const parsedActive = JSON.parse(searchActive.content[0].text);
    assert.equal(parsedActive.count, 0);

    // Verify READ_ONLY_ANNOTATIONS constant shape
    assert.deepEqual(READ_ONLY_ANNOTATIONS, {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("schema upgrade: opening an older schema_version DB cleanly rebuilds derived tables to v2", () => {
  const { dbPath, sessionsDir, tmp } = setup();
  try {
    // Create a legacy v1 schema DB lacking is_on_active_branch / branch_count
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    const oldDb = new DatabaseSync(dbPath);
    oldDb.exec(`
      CREATE TABLE index_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      INSERT INTO index_meta VALUES ('schema_version', '1');
      CREATE TABLE sessions (id TEXT PRIMARY KEY, file_path TEXT NOT NULL);
      CREATE TABLE turns (rowid INTEGER PRIMARY KEY, session_id TEXT, seq INTEGER);
    `);
    oldDb.close();

    // Opening with LogIndex must cleanly upgrade to SCHEMA_VERSION and sync
    const index = new LogIndex({ dbPath, sessionsDir });
    try {
      const sum = index.syncAll();
      assert.equal(sum.errors.length, 0);
      assert.equal(sum.discovered, 3);
      const ver = index.query("SELECT value FROM index_meta WHERE key = 'schema_version'");
      assert.equal(ver.rows[0].value, SCHEMA_VERSION);
      const cols = index.query("SELECT branch_count, active_leaf_id FROM sessions LIMIT 1");
      assert.equal(cols.ok, true);
    } finally {
      index.close();
    }
  } finally {
    rmrf(tmp);
  }
});
