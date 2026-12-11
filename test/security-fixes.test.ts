/**
 * security-fixes.test.ts — regression tests for all security audit findings
 * (FIND-01 through FIND-14) verified against the hardened hybrid implementation.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { LogIndex } from "../src/indexer.ts";
import { MAX_CONTENT_CHARS, truncateContent } from "../src/parse.ts";
import { validateReadonlySql } from "../src/query.ts";
import { SCHEMA_VERSION } from "../src/schema.ts";
import { scrubSecrets } from "../src/scrub.ts";
import {
  MAX_OUTPUT_BYTES,
  MAX_OUTPUT_LINES,
  createToolHandlers,
  handleLogMemoryCommand,
} from "../src/tools.ts";
import { mkTmpDir, rmrf } from "./helpers.mjs";

function makeHeader(id: string, extra: Record<string, unknown> = {}) {
  return JSON.stringify({
    type: "session",
    version: 3,
    id,
    timestamp: "2026-01-01T00:00:00.000Z",
    cwd: "/tmp/sec-test",
    ...extra,
  });
}

function makeMsg(id: string, parentId: string | null, content: unknown) {
  return JSON.stringify({
    type: "message",
    id,
    parentId,
    timestamp: "2026-01-01T00:01:00.000Z",
    message: { role: "user", content },
  });
}

function hasLoneSurrogate(str: string): boolean {
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

// ===========================================================================
// FIND-01 & FIND-11: Secret scrubbing completeness, ordering, metadata, no over-match
// ===========================================================================

test("FIND-01: all 25 audit checklist secrets, toolCall args, metadata, and straddling PEM are scrubbed (0 leaks) while verbatim reads stay verbatim", () => {
  const tmp = mkTmpDir("plm-sec-f1-");
  const sessionsDir = path.join(tmp, "sessions");
  const projDir = path.join(sessionsDir, "--sec--");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  fs.mkdirSync(projDir, { recursive: true });

  const secrets: Array<{ name: string; needle: string; sample: string }> = [
    { name: "PEM RSA", needle: "MIIEowIBAAKCAQEAtestDummyKeyBody1234567890", sample: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestDummyKeyBody1234567890\n-----END RSA PRIVATE KEY-----" },
    { name: "PGP private", needle: "lQOYBFtestPGPDummySecretBody99999", sample: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFtestPGPDummySecretBody99999\n-----END PGP PRIVATE KEY BLOCK-----" },
    { name: "Anthropic", needle: "sk-ant-api03-TESTDUMMYKEY1234567890abcdef", sample: "sk-ant-api03-TESTDUMMYKEY1234567890abcdef" },
    { name: "OpenAI proj", needle: "sk-proj-TESTDUMMYPROJ1234567890abcdef", sample: "sk-proj-TESTDUMMYPROJ1234567890abcdef" },
    { name: "GitHub ghp", needle: "ghp_TestDummyToken1234567890abcdef12", sample: "ghp_TestDummyToken1234567890abcdef12" },
    { name: "GitHub pat", needle: "github_pat_11AAAAAAA0123456789_TestDummySecretABCDEF", sample: "github_pat_11AAAAAAA0123456789_TestDummySecretABCDEF" },
    { name: "AWS AKIA", needle: "AKIAIOSFODNN7EXAMPLE", sample: "aws AKIAIOSFODNN7EXAMPLE" },
    { name: "AWS ASIA", needle: "ASIAIOSFODNN7EXAMPLE", sample: "aws ASIAIOSFODNN7EXAMPLE" },
    // Dummy secret assembled at runtime: the repo must stay free of literal
    // token-shaped strings so GitHub push-protection scanners don't flag test fixtures.
    { name: "Slack bot token", needle: ["xox", "b-123456789012-123456789012-TestDummySlackToken"].join(""), sample: "slack " + ["xox", "b-123456789012-123456789012-TestDummySlackToken"].join("") },
    { name: "Google AIza", needle: "AIzaSyTestDummyGoogleApiKey1234567890ab", sample: "google AIzaSyTestDummyGoogleApiKey1234567890ab" },
    { name: "Stripe secret key", needle: ["sk_", "live_51TestDummyStripeSecretKey1234567890"].join(""), sample: "stripe " + ["sk_", "live_51TestDummyStripeSecretKey1234567890"].join("") },
    { name: "HuggingFace hf_", needle: "hf_TestDummyHuggingFaceToken1234567890ab", sample: "hf_TestDummyHuggingFaceToken1234567890ab" },
    { name: "npm npm_", needle: "npm_TestDummyNpmToken1234567890abcdef12", sample: "npm_TestDummyNpmToken1234567890abcdef12" },
    { name: "PyPI pypi-", needle: "pypi-AgEIcHlwaS5vcmcCJTestDummyPypiToken1234567890", sample: "pypi-AgEIcHlwaS5vcmcCJTestDummyPypiToken1234567890" },
    { name: "JWT", needle: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.TestDummyJwtSignature12345", sample: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.TestDummyJwtSignature12345" },
    { name: "Postgres URL", needle: "SuperSecretDbPass99", sample: "postgres://admin:SuperSecretDbPass99@db.internal:5432/prod" },
    { name: "API_KEY=", needle: "DummyUnprefixedApiKey987654321", sample: "API_KEY=DummyUnprefixedApiKey987654321" },
    { name: "password quoted", needle: "DummyQuotedPass123", sample: 'password: "DummyQuotedPass123"' },
    { name: "OPENAI_API_KEY=", needle: "DummyEnvPrefixedKey9876543210", sample: "OPENAI_API_KEY=DummyEnvPrefixedKey9876543210" },
    { name: "DB_PASSWORD=", needle: "DummyDbPasswordQuoted99", sample: 'DB_PASSWORD="DummyDbPasswordQuoted99"' },
    { name: "AWS_SECRET_ACCESS_KEY=", needle: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", sample: "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" },
    { name: "JSON password", needle: "DummyJsonPasswordSecret99", sample: '{"password": "DummyJsonPasswordSecret99", "api_key": "DummyJsonApiKeySecret88"}' },
    { name: "Punctuation password", needle: "MyP@ssw0rd!2026#Secret", sample: "password=MyP@ssw0rd!2026#Secret" },
    { name: "Short password", needle: "Hunter2Pass!", sample: "password=Hunter2Pass!" },
    { name: "BIP-39 mnemonic", needle: "abandon ability able about above absent absorb abstract absurd abuse access accident", sample: "seed phrase: abandon ability able about above absent absorb abstract absurd abuse access accident" },
    { name: "Authorization Bearer", needle: "BearerOpaqueSecretToken9876543210abcdef", sample: "Authorization: Bearer BearerOpaqueSecretToken9876543210abcdef" },
  ];

  const lines: string[] = [
    makeHeader("f1-sess", {
      cwd: "/work/postgres://u:CwdSecretPass99@host/db",
      parentSession: "/work/sk-ant-api03-ParentLeakKey1234567890.jsonl",
    }),
  ];
  let prev: string | null = null;
  let seqId = 1;
  for (const s of secrets) {
    const id = `s${seqId++}`;
    lines.push(makeMsg(id, prev, s.sample));
    prev = id;
  }
  // toolCall JSON args
  lines.push(
    JSON.stringify({
      type: "message",
      id: `s${seqId}`,
      parentId: prev,
      timestamp: "2026-01-01T00:02:00.000Z",
      message: {
        role: "assistant",
        content: [
          {
            type: "toolCall",
            name: "http_request",
            arguments: { password: "ToolCallSecretPassword99", api_key: "ToolCallDummyApiKey12345678" },
          },
          {
            type: "toolCall",
            name: "write_file",
            arguments: {
              path: ".env",
              content:
                'OPENAI_API_KEY="ToolCallEscapedEnvKey987654"\nDB_PASSWORD="ToolCallEscapedDbPass99"\nCLOUDFLARE_API_TOKEN=ToolCallCfApiToken12345678\nPRIVATE_KEY="ToolCallPrivateKeyVal99"\n',
              nestedJson: JSON.stringify({ password: "ToolCallNestedJsonPass99", api_token: "ToolCallNestedToken12345" }),
            },
          },
        ],
      },
    }),
  );
  prev = `s${seqId++}`;
  // session_info name with secrets
  lines.push(
    JSON.stringify({
      type: "session_info",
      id: `s${seqId}`,
      parentId: prev,
      timestamp: "2026-01-01T00:03:00.000Z",
      name: "debug postgres://admin:MetaLeakPass99@db.local/app sk-ant-api03-MetaLeakKey1234567890",
    }),
  );
  prev = `s${seqId++}`;
  // PEM key straddling the 256 KB tail boundary
  const pemHeader = "-----BEGIN RSA PRIVATE KEY-----\n";
  const pemBody = "MIIEtruncLeakBody9876543210ABCDEF".repeat(20) + "\n";
  const pemFooter = "-----END RSA PRIVATE KEY-----\n";
  const straddling =
    "A".repeat(2000) +
    pemHeader +
    pemBody +
    pemFooter +
    "Z".repeat(MAX_CONTENT_CHARS - pemBody.length - pemFooter.length);
  lines.push(makeMsg(`s${seqId++}`, prev, straddling));

  fs.writeFileSync(path.join(projDir, "2026-01-01T00-00-00-000Z_f1-sess.jsonl"), lines.join("\n") + "\n");

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();
    const rawDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const turnsText = rawDb
        .prepare("SELECT content_text FROM turns")
        .all()
        .map((r) => String((r as { content_text: string }).content_text))
        .join("\n");
      const ftsText = rawDb
        .prepare("SELECT content_text FROM turns_fts")
        .all()
        .map((r) => String((r as { content_text: string }).content_text))
        .join("\n");
      const sess = rawDb
        .prepare("SELECT name, cwd, parent_session FROM sessions WHERE id = 'f1-sess'")
        .get() as { name: string; cwd: string; parent_session: string };

      for (const s of secrets) {
        assert.equal(turnsText.includes(s.needle), false, `LEAKED in turns: ${s.name}`);
        assert.equal(ftsText.includes(s.needle), false, `LEAKED in turns_fts: ${s.name}`);
      }
      assert.equal(turnsText.includes("ToolCallSecretPassword99"), false);
      assert.equal(turnsText.includes("ToolCallDummyApiKey12345678"), false);
      assert.equal(turnsText.includes("ToolCallEscapedEnvKey987654"), false);
      assert.equal(turnsText.includes("ToolCallEscapedDbPass99"), false);
      assert.equal(turnsText.includes("ToolCallCfApiToken12345678"), false);
      assert.equal(turnsText.includes("ToolCallPrivateKeyVal99"), false);
      assert.equal(turnsText.includes("ToolCallNestedJsonPass99"), false);
      assert.equal(turnsText.includes("ToolCallNestedToken12345"), false);
      assert.equal(turnsText.includes("MIIEtruncLeakBody9876543210ABCDEF"), false);
      assert.equal(sess.name.includes("MetaLeakPass99"), false);
      assert.equal(sess.name.includes("MetaLeakKey1234567890"), false);
      assert.equal(sess.cwd.includes("CwdSecretPass99"), false);
      assert.equal(sess.parent_session.includes("ParentLeakKey1234567890"), false);
    } finally {
      rawDb.close();
    }

    // Verbatim read boundary preserved
    const win = index.readWindow({ sessionId: "f1-sess", fromSeq: 1, toSeq: 1 });
    assert.ok(win.lines[0].verbatim.includes("MIIEowIBAAKCAQEAtestDummyKeyBody1234567890"));

    // FIND-11: placeholders & innocent content preserved
    for (const innocent of [
      "session 550e8400-e29b-41d4-a716-446655440000",
      "commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4",
      "https://api.example.com:8443/v1/users/alice@example.com",
      "API_KEY=$OPENAI_API_KEY",
      'API_KEY="$OPENAI_API_KEY"',
      'password: "<your-password-here>"',
      "token: 50000 and max_tokens: 4096",
      "secret: true",
      'password: "must be at least 12 characters"',
    ]) {
      assert.equal(scrubSecrets(innocent).text, innocent, `over-matched: ${innocent}`);
    }

    // ReDoS resilience on unclosed BEGIN markers
    const t0 = performance.now();
    scrubSecrets("-----BEGIN RSA PRIVATE KEY----- ".repeat(4000) + "X".repeat(120_000));
    assert.ok(performance.now() - t0 < 200, "scrubber should finish in linear time");
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// FIND-02: Symlink containment on sessionsDir and dbPath/sidecars/dir
// ===========================================================================

test("FIND-02: symlinks on sessionsDir files/dirs and dbPath/sidecars/parent dir are strictly rejected", () => {
  const tmp = mkTmpDir("plm-sec-f2-");
  const sessionsDir = path.join(tmp, "sessions");
  const projDir = path.join(sessionsDir, "--proj--");
  const outsideDir = path.join(tmp, "outside");
  fs.mkdirSync(projDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  // External file & subdir
  const extFile = path.join(outsideDir, "secret.jsonl");
  fs.writeFileSync(extFile, JSON.stringify({ type: "ext", secret: "OUTSIDE_ESCAPE_TOKEN" }) + "\n");
  const extSubdir = path.join(outsideDir, "ext-sub");
  fs.mkdirSync(extSubdir, { recursive: true });
  fs.writeFileSync(
    path.join(extSubdir, "2026-01-01T00-00-00_sub.jsonl"),
    JSON.stringify({ type: "ext", secret: "OUTSIDE_SUBDIR_TOKEN" }) + "\n",
  );

  // Symlinked file and symlinked subdir inside sessionsDir
  fs.symlinkSync(extFile, path.join(projDir, "2026-01-01T00-00-00_link.jsonl"));
  fs.symlinkSync(extSubdir, path.join(sessionsDir, "--symlink-proj--"));

  const validDb = path.join(tmp, "db", "index.sqlite");
  const index = new LogIndex({ dbPath: validDb, sessionsDir });
  try {
    const sum = index.syncAll();
    assert.equal(sum.discovered, 0, "symlinks inside sessionsDir must not be discovered");
    assert.equal(index.search({ query: "OUTSIDE_ESCAPE_TOKEN" }).length, 0);
    assert.equal(index.search({ query: "OUTSIDE_SUBDIR_TOKEN" }).length, 0);

    // Symlinked dbPath (dangling) must throw without creating external target
    const victimFile = path.join(outsideDir, "victim-db.txt");
    const symDbPath = path.join(tmp, "sym.sqlite");
    fs.symlinkSync(victimFile, symDbPath);
    const idxSymDb = new LogIndex({ dbPath: symDbPath, sessionsDir });
    assert.throws(() => idxSymDb.open(), /refusing symbolic link/i);
    assert.equal(fs.existsSync(victimFile), false);

    // Symlinked -wal sidecar must throw without clobbering or chmodding victim
    const victimWal = path.join(outsideDir, "victim-wal.txt");
    fs.writeFileSync(victimWal, "PRESERVE_ME", { mode: 0o644 });
    fs.chmodSync(victimWal, 0o644);
    const dbWithSymWal = path.join(tmp, "sym-wal.sqlite");
    fs.symlinkSync(victimWal, `${dbWithSymWal}-wal`);
    const idxSymWal = new LogIndex({ dbPath: dbWithSymWal, sessionsDir });
    assert.throws(() => idxSymWal.open(), /refusing symbolic link/i);
    assert.equal(fs.readFileSync(victimWal, "utf8"), "PRESERVE_ME");
    assert.equal(fs.statSync(victimWal).mode & 0o777, 0o644);

    // Symlinked DB parent directory must throw without changing target dir mode
    const victimDir = path.join(outsideDir, "victim-dir");
    fs.mkdirSync(victimDir, { mode: 0o755 });
    fs.chmodSync(victimDir, 0o755);
    const symDir = path.join(tmp, "sym-parent");
    fs.symlinkSync(victimDir, symDir);
    const idxSymDir = new LogIndex({ dbPath: path.join(symDir, "index.sqlite"), sessionsDir });
    assert.throws(() => idxSymDir.open(), /refusing symbolic link/i);
    assert.equal(fs.statSync(victimDir).mode & 0o777, 0o755);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// FIND-03: Multi-process concurrency (cold start + warm DB + UNIQUE invariant)
// ===========================================================================

test("FIND-03: two concurrent processes sharing a DB produce 0 busy crashes and 0 duplicate turns", async () => {
  const tmp = mkTmpDir("plm-sec-f3-");
  const sessionsDir = path.join(tmp, "sessions");
  const projDir = path.join(sessionsDir, "--conc--");
  fs.mkdirSync(projDir, { recursive: true });

  for (let f = 0; f < 30; f++) {
    const lines = [makeHeader(`conc-${f}`)];
    for (let t = 1; t <= 20; t++) {
      lines.push(makeMsg(`c${f}-${t}`, t === 1 ? null : `c${f}-${t - 1}`, `session ${f} turn ${t}`));
    }
    fs.writeFileSync(
      path.join(projDir, `2026-01-01T00-00-${String(f).padStart(2, "0")}_conc-${f}.jsonl`),
      lines.join("\n") + "\n",
    );
  }

  const workerPath = path.join(tmp, "worker.mjs");
  const indexerUrl = new URL("../src/indexer.ts", import.meta.url).href;
  fs.writeFileSync(
    workerPath,
    `
import { LogIndex } from ${JSON.stringify(indexerUrl)};
const [dbPath, sessionsDir] = process.argv.slice(2);
const idx = new LogIndex({ dbPath, sessionsDir });
try {
  const s = idx.syncAll();
  console.log(JSON.stringify({ ok: true, errors: s.errors.length, turns: idx.getStats().turnCount }));
} catch (e) {
  console.log(JSON.stringify({ ok: false, error: e.message }));
} finally {
  idx.close();
}
`,
  );

  const runWorker = (db: string) =>
    new Promise<{ ok: boolean; errors?: number; turns?: number; error?: string }>((resolve) => {
      const child = spawn(process.execPath, [workerPath, db, sessionsDir], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let out = "";
      child.stdout.on("data", (d) => (out += d));
      child.on("close", () => resolve(JSON.parse(out.trim())));
    });

  try {
    // 1. Cold start (both processes open a non-existent DB simultaneously)
    const coldDb = path.join(tmp, "cold.sqlite");
    const [c1, c2] = await Promise.all([runWorker(coldDb), runWorker(coldDb)]);
    assert.equal(c1.ok, true, `cold p1 failed: ${c1.error}`);
    assert.equal(c2.ok, true, `cold p2 failed: ${c2.error}`);
    assert.equal(c1.errors, 0);
    assert.equal(c2.errors, 0);

    const checkCold = new DatabaseSync(coldDb, { readOnly: true });
    assert.equal((checkCold.prepare("PRAGMA integrity_check").get() as { integrity_check: string }).integrity_check, "ok");
    assert.equal((checkCold.prepare("SELECT count(*) AS n FROM turns").get() as { n: number }).n, 600);
    assert.equal(
      (
        checkCold
          .prepare(
            "SELECT count(*) AS n FROM (SELECT session_id, seq FROM turns GROUP BY session_id, seq HAVING count(*) > 1)",
          )
          .get() as { n: number }
      ).n,
      0,
    );
    checkCold.close();

    // 2. Warm DB (pre-initialized schema, concurrent syncAll)
    const warmDb = path.join(tmp, "warm.sqlite");
    const init = new LogIndex({ dbPath: warmDb, sessionsDir });
    init.open();
    init.close();

    const [w1, w2] = await Promise.all([runWorker(warmDb), runWorker(warmDb)]);
    assert.equal(w1.ok, true, `warm p1 failed: ${w1.error}`);
    assert.equal(w2.ok, true, `warm p2 failed: ${w2.error}`);
    assert.equal(w1.errors, 0);
    assert.equal(w2.errors, 0);

    const checkWarm = new DatabaseSync(warmDb, { readOnly: true });
    assert.equal((checkWarm.prepare("PRAGMA integrity_check").get() as { integrity_check: string }).integrity_check, "ok");
    assert.equal((checkWarm.prepare("SELECT count(*) AS n FROM turns").get() as { n: number }).n, 600);
    assert.equal(
      (
        checkWarm
          .prepare(
            "SELECT count(*) AS n FROM (SELECT session_id, seq FROM turns GROUP BY session_id, seq HAVING count(*) > 1)",
          )
          .get() as { n: number }
      ).n,
      0,
    );
    checkWarm.close();

    // 3. Schema UNIQUE(session_id, seq) enforces non-duplication directly
    const rw = new DatabaseSync(warmDb);
    assert.throws(
      () =>
        rw
          .prepare(
            "INSERT INTO turns (session_id, seq, byte_offset, byte_len, type, chars, content_text) VALUES ('conc-0', 1, 0, 10, 'message', 1, 'x')",
          )
          .run(),
      /UNIQUE constraint failed/i,
    );
    rw.close();
  } finally {
    rmrf(tmp);
  }
});

// ===========================================================================
// FIND-04: Corrupt DB and incomplete schemaless DB recovery
// ===========================================================================

test("FIND-04: corrupt DB and schemaless DB auto-recover on tool calls and /log-memory rebuild", async () => {
  const tmp = mkTmpDir("plm-sec-f4-");
  const sessionsDir = path.join(tmp, "sessions");
  const projDir = path.join(sessionsDir, "--rec--");
  fs.mkdirSync(projDir, { recursive: true });
  fs.writeFileSync(
    path.join(projDir, "2026-01-01T00-00-00_rec-1.jsonl"),
    makeHeader("rec-1") + "\n" + makeMsg("m1", null, "recoverable turn alpha") + "\n",
  );

  try {
    // (a) Corrupt garbage bytes DB -> auto-recovers on sessions_list / sessions_search
    const corruptDb = path.join(tmp, "corrupt.sqlite");
    fs.writeFileSync(corruptDb, "NOT A VALID SQLITE FILE — CORRUPTED GARBAGE BYTES");
    const idxCorrupt = new LogIndex({ dbPath: corruptDb, sessionsDir });
    const handlers = createToolHandlers(idxCorrupt);
    const listRes = await handlers.sessions_list({});
    assert.equal(Boolean(listRes.isError), false);
    assert.equal(JSON.parse(listRes.content[0].text).count, 1);

    // Corrupt again and recover explicitly via /log-memory rebuild
    idxCorrupt.close();
    idxCorrupt.reopen();
    fs.writeFileSync(corruptDb, "CORRUPTED AGAIN");
    const rebuildOut = await handleLogMemoryCommand(idxCorrupt, "rebuild");
    assert.equal(rebuildOut.level, "info");
    assert.match(rebuildOut.message, /rebuilt=1, \+1 turns, errors=0/);
    idxCorrupt.close();

    // (b) Incomplete legacy DB missing index_meta row -> auto-resets and upgrades
    const noMetaDb = path.join(tmp, "nometa.sqlite");
    const legacy = new DatabaseSync(noMetaDb);
    legacy.exec(`
      CREATE TABLE sessions (id TEXT PRIMARY KEY, file_path TEXT NOT NULL);
      CREATE TABLE turns (rowid INTEGER PRIMARY KEY, session_id TEXT, content_text TEXT);
      CREATE TABLE files (path TEXT PRIMARY KEY, size INTEGER);
    `);
    legacy.close();

    const idxNoMeta = new LogIndex({ dbPath: noMetaDb, sessionsDir });
    const sum = idxNoMeta.syncAll();
    assert.equal(sum.errors.length, 0);
    assert.equal(idxNoMeta.getStats().turnCount, 1);
    const ver = idxNoMeta.query("SELECT value FROM index_meta WHERE key = 'schema_version'");
    assert.equal(ver.rows[0]?.value, SCHEMA_VERSION);
    idxNoMeta.close();
  } finally {
    rmrf(tmp);
  }
});

// ===========================================================================
// FIND-05 & FIND-06: Quoted load_extension, pragma_* TVFs, NaN cap, RECURSIVE/zeroblob
// ===========================================================================

test("FIND-05 & FIND-06: Layer 2 blocks quoted load_extension, pragma_* TVFs, RECURSIVE, zeroblob, and NaN cap bypass", () => {
  const blocked = [
    'SELECT "load_extension"(\'/tmp/x\')',
    "SELECT `load_extension`('/tmp/x')",
    "SELECT [load_extension]('/tmp/x')",
    "SELECT * FROM pragma_database_list",
    'SELECT * FROM "pragma_database_list"',
    "SELECT * FROM pragma_compile_options",
    "SELECT * FROM pragma_query_only",
    "SELECT * FROM pragma_optimize",
    "SELECT * FROM pragma_table_info('turns')",
    "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x < 10) SELECT * FROM c",
    "SELECT hex(zeroblob(1000000))",
    'SELECT "zeroblob"(1000000)',
    "SELECT randomblob(1000000)",
    "SELECT length(printf('%10000000s', 'a'))",
    'SELECT "printf"(\'%10000000s\', \'a\')',
    "SELECT length(format('%10000000s', 'a'))",
    'SELECT "format"(\'%10000000s\', \'a\')',
  ];
  for (const sql of blocked) {
    assert.equal(validateReadonlySql(sql).ok, false, `expected BLOCKED: ${sql}`);
  }

  // Verify NaN maxRows does not bypass DEFAULT_MAX_ROWS / HARD_MAX_ROWS
  const tmp = mkTmpDir("plm-sec-f6-");
  const sessionsDir = path.join(tmp, "sessions");
  const projDir = path.join(sessionsDir, "--cap--");
  fs.mkdirSync(projDir, { recursive: true });
  const lines = [makeHeader("cap-sess")];
  for (let i = 1; i <= 150; i++) {
    lines.push(makeMsg(`m${i}`, i === 1 ? null : `m${i - 1}`, `row ${i}`));
  }
  fs.writeFileSync(path.join(projDir, "2026-01-01T00-00-00_cap.jsonl"), lines.join("\n") + "\n");

  const index = new LogIndex({ dbPath: path.join(tmp, "cap.sqlite"), sessionsDir });
  try {
    index.syncAll();
    const nanRes = index.query("SELECT seq FROM turns", Number.NaN);
    assert.equal(nanRes.ok, true);
    assert.equal(nanRes.rows.length, 100);
    assert.equal(nanRes.truncated, true);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// FIND-07: 50 KB / 2,000-line output cap + valid JSON on truncation
// ===========================================================================

test("FIND-07: tool outputs stay within 50 KB UTF-8 bytes & 2,000 lines and always emit valid JSON", async () => {
  const tmp = mkTmpDir("plm-sec-f7-");
  const sessionsDir = path.join(tmp, "sessions");
  const projDir = path.join(sessionsDir, "--big--");
  fs.mkdirSync(projDir, { recursive: true });

  const lines = [makeHeader("big-sess")];
  for (let i = 1; i <= 150; i++) {
    lines.push(makeMsg(`b${i}`, i === 1 ? null : `b${i - 1}`, `turn ${i} ` + "😀".repeat(600)));
  }
  fs.writeFileSync(path.join(projDir, "2026-01-01T00-00-00_big.jsonl"), lines.join("\n") + "\n");

  const index = new LogIndex({ dbPath: path.join(tmp, "big.sqlite"), sessionsDir });
  try {
    const handlers = createToolHandlers(index);
    const readRes = await handlers.sessions_read({ session_id: "big-sess", max_lines: 200 });
    const rText = readRes.content[0].text;
    assert.ok(Buffer.byteLength(rText, "utf8") <= MAX_OUTPUT_BYTES);
    assert.ok(rText.split("\n").length <= MAX_OUTPUT_LINES);
    const parsedRead = JSON.parse(rText);
    assert.equal(parsedRead.outputTruncated, true);
    assert.equal(readRes.details?.lines, parsedRead.lines.length);

    const queryRes = await handlers.sessions_query({
      sql: "SELECT seq, content_text FROM turns",
      max_rows: 500,
    });
    const qText = queryRes.content[0].text;
    assert.ok(Buffer.byteLength(qText, "utf8") <= MAX_OUTPUT_BYTES);
    assert.ok(qText.split("\n").length <= MAX_OUTPUT_LINES);
    const parsedQuery = JSON.parse(qText);
    assert.equal(parsedQuery.outputTruncated, true);
    assert.equal(queryRes.details?.row_count, parsedQuery.rows.length);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// FIND-08, FIND-09, FIND-10, FIND-14: BOM, surrogate splits, CRLF, no-NL append, NUL, LIKE
// ===========================================================================

test("FIND-08/09/10/14: BOM header, UTF-16 surrogates, CRLF, no-newline append seq, NUL bytes, and LIKE escaping", () => {
  const tmp = mkTmpDir("plm-sec-edge-");
  const sessionsDir = path.join(tmp, "sessions");
  const projDir = path.join(sessionsDir, "--edge--");
  fs.mkdirSync(projDir, { recursive: true });

  // BOM file
  const bomFile = path.join(projDir, "2026-01-01T00-00-00_bom.jsonl");
  fs.writeFileSync(
    bomFile,
    "\uFEFF" + makeHeader("explicit-bom-id", { cwd: "/expected/bom" }) + "\n" + makeMsg("b1", null, "bom text") + "\n",
  );

  // CRLF + session_info name without '%'
  const crlfFile = path.join(projDir, "2026-01-01T00-00-01_crlf.jsonl");
  fs.writeFileSync(
    crlfFile,
    makeHeader("crlf-id") +
      "\r\n" +
      JSON.stringify({ type: "session_info", id: "si1", parentId: null, timestamp: "2026-01-01T00:00:01.000Z", name: "plain_name" }) +
      "\r\n" +
      makeMsg("c1", "si1", "crlf line") +
      "\r\n",
  );

  // NUL byte line
  const nulFile = path.join(projDir, "2026-01-01T00-00-02_nul.jsonl");
  fs.writeFileSync(
    nulFile,
    makeHeader("nul-id") +
      "\n" +
      '{"type":"message","id":"n1","parentId":null,"timestamp":"2026-01-01T00:01:00.000Z","message":{"role":"user","content":"before\\u0000AFTER_NUL_TOKEN"}}\n',
  );

  // No-newline trailing JSON line
  const nonlFile = path.join(projDir, "2026-01-01T00-00-03_nonl.jsonl");
  fs.writeFileSync(nonlFile, makeHeader("nonl-id") + "\n" + makeMsg("nn1", null, "first no newline"));

  // Surrogate-straddling emoji line
  const emojiStr = "x" + "😀".repeat(MAX_CONTENT_CHARS / 2 + 10) + "y";
  assert.equal(hasLoneSurrogate(truncateContent(emojiStr)), false);
  const emojiFile = path.join(projDir, "2026-01-01T00-00-04_emoji.jsonl");
  fs.writeFileSync(emojiFile, makeHeader("emoji-id") + "\n" + makeMsg("em1", null, emojiStr) + "\n");

  const index = new LogIndex({ dbPath: path.join(tmp, "edge.sqlite"), sessionsDir });
  try {
    index.syncAll();

    // FIND-08: BOM header preserved
    const bomSess = index.query("SELECT id, cwd, version FROM sessions WHERE id = 'explicit-bom-id'");
    assert.equal(bomSess.rows.length, 1);
    assert.equal(bomSess.rows[0].cwd, "/expected/bom");
    assert.equal(bomSess.rows[0].version, 3);

    // FIND-10: CRLF no trailing \r
    const crlfWin = index.readWindow({ sessionId: "crlf-id", fromSeq: 2, toSeq: 2 });
    assert.equal(crlfWin.lines[0].verbatim.endsWith("\r"), false);

    // FIND-10: no-newline append keeps contiguous seq 1, 2
    fs.appendFileSync(nonlFile, "\n" + makeMsg("nn2", "nn1", "second after newline") + "\n");
    index.syncAll();
    const seqs = index.query("SELECT seq, entry_id FROM turns WHERE session_id = 'nonl-id' ORDER BY seq");
    assert.deepEqual(seqs.rows, [
      { seq: 1, entry_id: "nn1" },
      { seq: 2, entry_id: "nn2" },
    ]);

    // FIND-09: no lone surrogates in DB or readWindow truncation
    const dbEmoji = String(
      index.query("SELECT content_text FROM turns WHERE session_id = 'emoji-id'").rows[0]?.content_text ?? "",
    );
    assert.equal(dbEmoji.startsWith("\uFFFD"), false);
    assert.equal(hasLoneSurrogate(dbEmoji), false);
    const readEmoji = index.readWindow({ sessionId: "emoji-id", fromSeq: 1, toSeq: 1, maxCharsPerLine: 201 });
    assert.equal(hasLoneSurrogate(readEmoji.lines[0].verbatim), false);

    // FIND-14: NUL byte replaced with space -> SELECT intact and AFTER_NUL_TOKEN searchable
    const nulRow = index.query("SELECT content_text FROM turns WHERE session_id = 'nul-id'").rows[0];
    assert.equal(nulRow.content_text, "before AFTER_NUL_TOKEN");
    assert.equal(index.search({ query: "AFTER_NUL_TOKEN" }).length, 1);

    // FIND-14: LIKE wildcards escaped in nameContains
    assert.equal(index.listSessions({ nameContains: "%" }).length, 0);
    assert.equal(index.listSessions({ nameContains: "plain_name" }).length, 1);
  } finally {
    index.close();
    rmrf(tmp);
  }
});
