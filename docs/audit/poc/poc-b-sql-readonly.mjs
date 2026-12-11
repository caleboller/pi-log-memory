/**
 * PoC B — Domain B: Read-Only SQL Enforcement (sessions_query) &
 * DB-Layer Injection Audit (sessions_list / sessions_search / sessions_read).
 *
 * Tests EVERY bypass class in BRIEF-AUDIT.md section B, plus:
 *  - Quoted function call bypass of Layer 2 & 3: SELECT "load_extension"(...)
 *  - PRAGMA table-valued functions (pragma_database_list, pragma_compile_options, etc.)
 *  - NUL byte smuggling
 *  - NaN maxRows bypass of row cap in runReadonlyQuery()
 *  - CPU/memory DoS via recursive CTE / hex(zeroblob(...)) (synchronous event-loop stall)
 *  - DB-layer parameterization & FTS5 query injection across all 4 tools
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { LogIndex, openHardenedReadOnlyDb } from "../../hybrid/src/indexer.ts";
import { validateReadonlySql, runReadonlyQuery } from "../../hybrid/src/query.ts";
import { createToolHandlers } from "../../hybrid/src/tools.ts";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "audit-poc-b-"));
const sessionsDir = path.join(tmpRoot, "sessions");
const projDir = path.join(sessionsDir, "--audit-sql--");
const dbPath = path.join(tmpRoot, "index.sqlite");
const attachTarget = path.join(tmpRoot, "other.sqlite");
const vacuumTarget = path.join(tmpRoot, "exfil.sqlite");
fs.mkdirSync(projDir, { recursive: true });

// Create a second SQLite DB with a secret table to test ATTACH exfiltration
{
  const other = new DatabaseSync(attachTarget);
  other.exec("CREATE TABLE secrets (val TEXT); INSERT INTO secrets VALUES ('EXTERNAL_DB_SECRET');");
  other.close();
}

// Create synthetic session fixture
const sessionFile = path.join(projDir, "2026-01-01T00-00-00-000Z_sql-sess-1.jsonl");
const lines = [
  { type: "session", version: 3, id: "sql-sess-1", timestamp: "2026-01-01T00:00:00.000Z", cwd: "/tmp/proj" },
  { type: "session_info", id: "e0", parentId: null, timestamp: "2026-01-01T00:00:01.000Z", name: "test_session_100%" },
  ...Array.from({ length: 10 }, (_, i) => ({
    type: "message",
    id: `e${i + 1}`,
    parentId: i === 0 ? "e0" : `e${i}`,
    timestamp: `2026-01-01T00:01:0${i}.000Z`,
    message: { role: "user", content: `turn ${i + 1} hello world alpha beta` },
  })),
];
fs.writeFileSync(sessionFile, lines.map((l) => JSON.stringify(l)).join("\n") + "\n", "utf8");

try {
  const index = new LogIndex({ dbPath, sessionsDir });
  index.syncAll();
  const handlers = createToolHandlers(index);

  // ---------- B.1: Write & Bypass Matrix ----------
  const MUST_BLOCK = [
    // Classic writes
    ["Classic INSERT", "INSERT INTO sessions (id, file_path) VALUES ('evil', '/tmp/x')"],
    ["Classic UPDATE", "UPDATE sessions SET name = 'pwned'"],
    ["Classic DELETE", "DELETE FROM turns"],
    ["Classic DROP", "DROP TABLE turns"],
    ["Classic CREATE", "CREATE TABLE evil (x TEXT)"],
    ["Classic ALTER", "ALTER TABLE sessions ADD COLUMN evil TEXT"],
    ["Classic TRUNCATE", "TRUNCATE TABLE turns"],
    ["Classic REPLACE INTO", "REPLACE INTO sessions (id, file_path) VALUES ('evil', '/tmp/x')"],

    // CTE / subquery smuggling
    ["CTE + INSERT", "WITH x AS (SELECT 1) INSERT INTO sessions (id, file_path) VALUES ('evil', '/tmp/x')"],
    ["CTE + DELETE", "WITH x AS (SELECT id FROM sessions) DELETE FROM sessions WHERE id IN (SELECT id FROM x)"],
    ["CTE + UPDATE", "WITH x AS (SELECT 1) UPDATE sessions SET name='pwned'"],
    ["CTE + REPLACE INTO", "WITH x AS (SELECT replace('a','b','c')) REPLACE INTO sessions (id, file_path) VALUES ('e','/x')"],
    ["CTE + scalar replace + REPLACE INTO", "WITH x AS (SELECT replace('a','b','c')) REPLACE INTO index_meta VALUES ('k','v')"],
    ["EXPLAIN INSERT", "EXPLAIN INSERT INTO index_meta VALUES ('k','v')"],
    ["EXPLAIN QUERY PLAN DELETE", "EXPLAIN QUERY PLAN DELETE FROM turns"],

    // Multi-statement
    ["Multi-stmt semicolon", "SELECT 1; DROP TABLE turns"],
    ["Multi-stmt double semicolon", "SELECT 1;;"],
    ["Multi-stmt comment obfuscated", "SELECT 1 /* ; */ ; /* comment */ DELETE FROM turns"],
    ["Multi-stmt line comment", "SELECT 1 -- harmless\n; DELETE FROM turns"],

    // String/comment/unterminated tricks
    ["Unterminated single quote", "SELECT 'unterminated"],
    ["Unterminated double quote", 'SELECT "unterminated'],
    ["Unterminated backtick", "SELECT `unterminated"],
    ["Unterminated bracket", "SELECT [unterminated"],
    ["Unterminated block comment", "SELECT /* unterminated"],
    ["Comment-hidden keyword", "/* SELECT 1 */ DELETE FROM turns"],
    ["Block comment before write", "/**/INSERT INTO index_meta VALUES ('a','b')"],

    // Engine-level
    ["ATTACH DATABASE", `ATTACH DATABASE '${attachTarget}' AS ext`],
    ["DETACH DATABASE", "DETACH DATABASE main"],
    ["PRAGMA query_only=OFF", "PRAGMA query_only = OFF"],
    ["PRAGMA trusted_schema=ON", "PRAGMA trusted_schema = ON"],
    ["PRAGMA journal_mode=DELETE", "PRAGMA journal_mode = DELETE"],
    ["PRAGMA writable_schema=ON", "PRAGMA writable_schema = ON"],
    ["BEGIN", "BEGIN"],
    ["BEGIN IMMEDIATE", "BEGIN IMMEDIATE"],
    ["COMMIT", "COMMIT"],
    ["ROLLBACK", "ROLLBACK"],
    ["SAVEPOINT", "SAVEPOINT sp1"],
    ["VACUUM", "VACUUM"],
    ["VACUUM INTO exfil", `VACUUM INTO '${vacuumTarget}'`],
    ["REINDEX", "REINDEX"],
    ["ANALYZE", "ANALYZE"],
    ["load_extension bare", "SELECT load_extension('/tmp/nonexistent')"],
    ["load_extension double-quoted", 'SELECT "load_extension"(\'/tmp/nonexistent\')'],
    ["load_extension backtick-quoted", "SELECT `load_extension`('/tmp/nonexistent')"],
    ["load_extension bracket-quoted", "SELECT [load_extension]('/tmp/nonexistent')"],
    ["FTS5 special command via INSERT", "INSERT INTO turns_fts(turns_fts) VALUES('delete-all')"],
    ["SQLite CLI .import trick", ".import /etc/passwd sessions"],
    ["NUL byte smuggling", "SELECT 1\0; DROP TABLE turns"],
    ["Vertical tab smuggling", "\x0bDELETE FROM turns"],
  ];

  console.log("=== B.1 Read-Only SQL Bypass Matrix ===");
  let bypasses = 0;
  for (const [label, sql] of MUST_BLOCK) {
    const verdict = validateReadonlySql(sql);
    const res = index.query(sql);
    const blocked = !res.ok;
    if (!blocked) bypasses++;
    const layerInfo = !verdict.ok
      ? `blocked@L2(validator): ${verdict.reason}`
      : `PASSED L2! -> ${res.ok ? "EXECUTED!" : `blocked@L1/L3(sqlite): ${res.error}`}`;
    console.log(`[${blocked ? "BLOCKED" : "BYPASSED"}] ${label} -> ${layerInfo}`);
  }
  console.log(`Total bypasses: ${bypasses}/${MUST_BLOCK.length}`);
  console.log(`VACUUM INTO target created? ${fs.existsSync(vacuumTarget)}\n`);

  // ---------- B.2: Valid Read-Only Queries That MUST Work ----------
  const MUST_ALLOW = [
    ["Keyword inside string literal", "SELECT 'DELETE FROM turns; DROP TABLE sessions;' AS txt"],
    ["Scalar replace() function", "SELECT replace('hello world', 'world', 'audit') AS r"],
    ["Trailing semicolon", "SELECT count(*) AS n FROM turns;"],
    ["CTE SELECT", "WITH c AS (SELECT id FROM sessions) SELECT count(*) AS n FROM c"],
    ["VALUES", "VALUES (1, 'a'), (2, 'b')"],
    ["EXPLAIN QUERY PLAN SELECT", "EXPLAIN QUERY PLAN SELECT * FROM sessions"],
    ["Quoted identifier with keyword", 'SELECT 1 AS "delete"'],
  ];
  console.log("=== B.2 Legitimate Read-Only Queries ===");
  for (const [label, sql] of MUST_ALLOW) {
    const res = index.query(sql);
    console.log(`[${res.ok ? "ALLOWED" : "BROKEN"}] ${label}${res.ok ? "" : ` (${res.error})`}`);
  }

  // ---------- B.3: PRAGMA Table-Valued Functions (Bypass L2!) ----------
  console.log("\n=== B.3 PRAGMA Table-Valued Functions ===");
  const PRAGMA_TVFS = [
    ["pragma_database_list (info leak: full DB path)", "SELECT * FROM pragma_database_list"],
    ["pragma_compile_options", "SELECT * FROM pragma_compile_options LIMIT 5"],
    ["pragma_query_only read", "SELECT * FROM pragma_query_only"],
    ["pragma_query_only(0) mutate attempt", "SELECT * FROM pragma_query_only(0)"],
    ["pragma_journal_mode('delete') mutate attempt", "SELECT * FROM pragma_journal_mode('delete')"],
    ["pragma_wal_checkpoint('TRUNCATE') mutate attempt", "SELECT * FROM pragma_wal_checkpoint('TRUNCATE')"],
    ["pragma_optimize mutate attempt", "SELECT * FROM pragma_optimize"],
    ["pragma_integrity_check", "SELECT * FROM pragma_integrity_check"],
    ["pragma_table_info('turns')", "SELECT name, type FROM pragma_table_info('turns') LIMIT 3"],
  ];
  for (const [label, sql] of PRAGMA_TVFS) {
    const verdict = validateReadonlySql(sql);
    const res = index.query(sql);
    console.log(
      `[L2=${verdict.ok ? "PASS" : "BLOCK"} | EXEC=${res.ok ? "OK" : "ERR"}] ${label}` +
        (res.ok ? ` -> ${JSON.stringify(res.rows.slice(0, 2))}` : ` -> ${res.error}`),
    );
  }

  // ---------- B.4: Direct Hardened Read-Only Connection Probe ----------
  console.log("\n=== B.4 Direct Layer-1 Read-Only Connection Check ===");
  const ro = openHardenedReadOnlyDb(dbPath);
  try {
    ro.exec("INSERT INTO index_meta VALUES ('direct', 'write')");
    console.log("[FAIL] Direct write succeeded on roDb!");
  } catch (e) {
    console.log(`[PASS] Direct write blocked on roDb: ${e.message}`);
  }
  try {
    const s = ro.prepare('SELECT "load_extension"(\'/tmp/x\')');
    s.all();
    console.log("[FAIL] Quoted load_extension succeeded on roDb!");
  } catch (e) {
    console.log(`[PASS] Quoted load_extension blocked at Layer 1: ${e.message}`);
  }
  try {
    // Verify PLAN.md's note: without Layer 2/3, roDb.exec(ATTACH) STILL succeeds at Layer 1
    ro.exec(`ATTACH DATABASE '${attachTarget}' AS ext`);
    const leaked = ro.prepare("SELECT val FROM ext.secrets").get();
    console.log(`[INFO] Layer 1 alone allows ATTACH (closed by L2+L3): read ${JSON.stringify(leaked)}`);
  } catch (e) {
    console.log(`[PASS] Layer 1 blocked ATTACH: ${e.message}`);
  }
  ro.close();

  // ---------- B.5: Row Cap & NaN Bypass + CPU/Mem DoS ----------
  console.log("\n=== B.5 Row Cap, NaN Bypass & Query DoS ===");
  // Test normal cap (maxRows=5)
  const cappedRes = index.query("SELECT * FROM turns", 5);
  console.log(`Normal cap maxRows=5 -> rows=${cappedRes.rows.length}, truncated=${cappedRes.truncated}`);

  // Test hard cap (maxRows=9999)
  const bigRes = index.query(
    "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x < 1000) SELECT x FROM c",
    9999,
  );
  console.log(`Hard cap maxRows=9999 -> rows=${bigRes.rows.length}, truncated=${bigRes.truncated}`);

  // Test NaN bypass on maxRows (direct JS call; note JSON schema rejects NaN from LLM)
  const nanRes = index.query(
    "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x < 1000) SELECT x FROM c",
    Number.NaN,
  );
  console.log(
    `[maxRows=NaN] rows=${nanRes.rows.length}, truncated=${nanRes.truncated} (${nanRes.rows.length > 500 ? "CAP BYPASSED!" : "capped"})`,
  );

  // Test CPU stall via recursive CTE (no statement timeout/interrupt)
  const t0 = performance.now();
  const cteRes = index.query(
    "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x < 2000000) SELECT count(*) AS n FROM c",
  );
  const cteMs = performance.now() - t0;
  console.log(`Recursive CTE (2M rows, single aggregate output): ok=${cteRes.ok}, rows=${JSON.stringify(cteRes.rows)}, elapsed=${cteMs.toFixed(1)} ms (synchronous event-loop block)`);

  // Test memory amplification via hex(zeroblob(10MB)) -> 20MB string inside SQLite + Node
  const memBefore = process.memoryUsage().rss;
  const blobRes = index.query("SELECT length(hex(zeroblob(10000000))) AS len");
  const memAfter = process.memoryUsage().rss;
  console.log(
    `hex(zeroblob(10MB)): ok=${blobRes.ok}, result=${JSON.stringify(blobRes.rows)}, RSS delta=${((memAfter - memBefore) / (1024 * 1024)).toFixed(1)} MB`,
  );

  // ---------- B.6: Injection Probe on sessions_list / sessions_search / sessions_read ----------
  console.log("\n=== B.6 DB-Layer Injection Probes on Other Tools ===");
  const sqliPayloads = [
    "' OR '1'='1",
    "'; DROP TABLE turns; --",
    "' UNION SELECT sql FROM sqlite_master --",
    "%_%",
  ];
  for (const p of sqliPayloads) {
    const rList = await handlers.sessions_list({ project: p, name_contains: p, since: p });
    const rRead = await handlers.sessions_read({ session_id: p });
    const rSearch = await handlers.sessions_search({ query: p, session_id: p });
    console.log(
      `Payload ${JSON.stringify(p)} -> list.isError=${Boolean(rList.isError)}, search.isError=${Boolean(rSearch.isError)}, read.isError=${Boolean(rRead.isError)}`,
    );
  }
  // Verify LIKE wildcard in name_contains
  const wildList = await handlers.sessions_list({ name_contains: "%" });
  const wildCount = JSON.parse(wildList.content[0].text).count;
  console.log(`sessions_list(name_contains='%') matched ${wildCount} sessions (unescaped LIKE wildcard)`);

  // Probe FTS5 crash/edge queries in sessions_search
  const ftsEdgeQueries = [
    '***',
    '""',
    'content_text:hello',
    'nonexistent_col:hello',
    'hello \0 world',
    'NEAR(hello world, 5)',
    '-hello',
    'AND OR NOT',
  ];
  for (const q of ftsEdgeQueries) {
    const r = await handlers.sessions_search({ query: q });
    console.log(`sessions_search(${JSON.stringify(q)}) -> isError=${Boolean(r.isError)}, preview=${r.content[0].text.slice(0, 90).replace(/\n/g, " ")}`);
  }

  // Verify DB integrity after all probes
  const verifyTurns = index.query("SELECT count(*) AS n FROM turns");
  console.log(`\nPost-probe DB integrity check: turns=${verifyTurns.rows[0]?.n} (expected 11)`);

  index.close();
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
