/**
 * query.test.ts — read-only SQL enforcement: statement validation,
 * engine-level readOnly connection, row caps, schema discovery.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { validateReadonlySql, maskSqlLiterals, runReadonlyQuery } from "../src/query.ts";
import { LogIndex } from "../src/indexer.ts";
import { buildSessionsRoot, mkTmpDir, rmrf, ALL_FIXTURES } from "./helpers.mjs";

// ---------- pure validation ----------

test("validation: accepts read-only statements", () => {
  for (const sql of [
    "SELECT * FROM sessions",
    "select 1",
    "WITH x AS (SELECT 1 AS a) SELECT * FROM x",
    "VALUES (1,2)",
    "EXPLAIN SELECT * FROM turns",
    "SELECT 1;", // trailing semicolon fine
    "  SELECT 1  ",
    "SELECT 'delete from sessions' AS note", // keyword inside a string literal
    "SELECT 1 -- trailing comment\n",
    "SELECT /* block comment */ 1",
    "SELECT replace(content_text, 'a', 'b') FROM turns", // scalar REPLACE() is fine
  ]) {
    assert.equal(validateReadonlySql(sql).ok, true, `should accept: ${sql}`);
  }
});

test("validation: rejects writes, DDL, multi-statement, and attachments", () => {
  const bad: Array<[string, RegExp]> = [
    ["INSERT INTO sessions VALUES (1)", /only SELECT/],
    ["UPDATE sessions SET name = 'x'", /only SELECT/],
    ["DELETE FROM turns", /only SELECT/],
    ["DROP TABLE sessions", /only SELECT/],
    ["CREATE TABLE x (a)", /only SELECT/],
    ["REPLACE INTO sessions (id) VALUES ('x')", /forbidden|only SELECT/i],
    ["PRAGMA journal_mode = WAL", /only SELECT/],
    ["ATTACH DATABASE '/tmp/x.db' AS x", /only SELECT/],
    ["SELECT 1; DROP TABLE sessions", /multiple statements/],
    ["SELECT 1; SELECT 2", /multiple statements/],
    ["", /empty/],
    ["   ", /empty/],
    ["BEGIN", /only SELECT/],
    ["VACUUM", /only SELECT/],
  ];
  for (const [sql, re] of bad) {
    const v = validateReadonlySql(sql);
    assert.equal(v.ok, false, `should reject: ${sql}`);
    if (!v.ok) assert.match(v.reason, re, `reason for ${sql}`);
  }
});

test("validation: keyword smuggling via comments/strings is handled", () => {
  // Keyword hidden in a comment: masked, statement is a plain SELECT -> allowed,
  // and even if it weren't masked, the readOnly connection is the backstop.
  assert.equal(validateReadonlySql("SELECT 1 /* ; INSERT INTO x */").ok, true);
  // Keyword inside a string literal is fine.
  assert.equal(validateReadonlySql("SELECT 'INSERT INTO x'").ok, true);
  // But an actual second statement after a comment is still caught.
  assert.equal(validateReadonlySql("SELECT 1; -- c\nINSERT INTO x VALUES (1)").ok, false);
});

test("maskSqlLiterals blanks strings and comments", () => {
  const masked = maskSqlLiterals("SELECT 'abc' -- note\n/* x */ \"col\"");
  assert.doesNotMatch(masked, /abc/);
  assert.doesNotMatch(masked, /note/);
  assert.doesNotMatch(masked, /col/);
  assert.match(masked, /SELECT/);
});

// ---------- engine-level enforcement ----------

test("engine: a readOnly connection refuses writes even if validation is bypassed", () => {
  const tmp = mkTmpDir("plm-query-");
  const dbPath = path.join(tmp, "index.sqlite");
  // Build a real DB with the indexer, then open a readOnly connection.
  const sessionsDir = path.join(tmp, "sessions");
  buildSessionsRoot(sessionsDir, ALL_FIXTURES);
  const index = new LogIndex({ dbPath, sessionsDir });
  index.syncAll();
  index.close();

  const ro = new DatabaseSync(dbPath, { readOnly: true });
  assert.throws(() => ro.exec("INSERT INTO sessions (id) VALUES ('x')"), /readonly|read-only/i);
  assert.throws(() => ro.exec("UPDATE sessions SET name = 'x'"), /readonly|read-only/i);
  assert.throws(() => ro.exec("CREATE TABLE z (a)"), /readonly|read-only/i);
  // Reads still work.
  const rows = ro.prepare("SELECT COUNT(*) AS n FROM sessions").all();
  assert.equal(Number((rows[0] as { n: number }).n), 3);
  ro.close();
  rmrf(tmp);
});

test("LogIndex.query: runs validated read-only SQL with caps", () => {
  const tmp = mkTmpDir("plm-query-");
  const sessionsDir = path.join(tmp, "sessions");
  buildSessionsRoot(sessionsDir, ALL_FIXTURES);
  const index = new LogIndex({ dbPath: path.join(tmp, "index.sqlite"), sessionsDir });
  try {
    index.syncAll();

    const ok = index.query("SELECT id, name FROM sessions ORDER BY id");
    assert.equal(ok.ok, true);
    assert.equal(ok.rows.length, 3);
    assert.deepEqual(ok.columns, ["id", "name"]);

    // Rejected at validation layer.
    const bad = index.query("INSERT INTO sessions (id) VALUES ('x')");
    assert.equal(bad.ok, false);
    assert.match(bad.error ?? "", /only SELECT/);

    const multi = index.query("SELECT 1; SELECT 2");
    assert.equal(multi.ok, false);

    // Row cap enforced with truncated flag.
    const capped = index.query("SELECT rowid FROM turns", 2);
    assert.equal(capped.ok, true);
    assert.equal(capped.rows.length, 2);
    assert.equal(capped.truncated, true);

    // schema_info gives the agent schema scent.
    const schema = index.query("SELECT COUNT(*) AS n FROM schema_info");
    assert.ok(Number(schema.rows[0].n) >= 30);

    // SQL errors surface as errors, not exceptions.
    const err = index.query("SELECT * FROM nonexistent_table");
    assert.equal(err.ok, false);
    assert.match(err.error ?? "", /no such table/i);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("runReadonlyQuery caps at HARD_MAX_ROWS regardless of request", () => {
  const tmp = mkTmpDir("plm-query-");
  const sessionsDir = path.join(tmp, "sessions");
  buildSessionsRoot(sessionsDir, ALL_FIXTURES);
  const index = new LogIndex({ dbPath: path.join(tmp, "index.sqlite"), sessionsDir });
  try {
    index.syncAll();
    const res = index.query("SELECT rowid FROM turns", 99999);
    assert.ok(res.ok);
    assert.ok(res.rows.length <= 500);
  } finally {
    index.close();
    rmrf(tmp);
  }
});