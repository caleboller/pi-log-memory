/**
 * PoC E — Domain E: Resource Limits, Pathological Inputs, Concurrency,
 * and Schema-Migration / Corrupt-DB Recovery.
 *
 * Tests EVERY item in BRIEF-AUDIT.md section E empirically.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawn } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { LogIndex } from "../../../src/indexer.ts";
import { createToolHandlers, handleLogMemoryCommand } from "../../../src/tools.ts";
import { MAX_CONTENT_CHARS, truncateContent } from "../../../src/parse.ts";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "audit-poc-e-"));

function makeHeader(id, extra = {}) {
  return JSON.stringify({
    type: "session",
    version: 3,
    id,
    timestamp: "2026-01-01T00:00:00.000Z",
    cwd: "/tmp/robust",
    ...extra,
  });
}

function makeMsg(id, parentId, content, seqTs = "2026-01-01T00:01:00.000Z") {
  return JSON.stringify({
    type: "message",
    id,
    parentId,
    timestamp: seqTs,
    message: { role: "user", content },
  });
}

function hasLoneSurrogate(str) {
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

try {
  // ---------- E.1a: 100MB Session File ----------
  console.log("=== E.1a 100MB Session File ===");
  {
    const sDir = path.join(tmpRoot, "e1a-sessions");
    const pDir = path.join(sDir, "--huge--");
    fs.mkdirSync(pDir, { recursive: true });
    const hugeFile = path.join(pDir, "2026-01-01T00-00-00-000Z_huge-100mb.jsonl");
    const fd = fs.openSync(hugeFile, "w");
    fs.writeSync(fd, makeHeader("huge-100mb") + "\n");
    // Write ~25,000 lines of ~4.1KB each (~104 MB total)
    const pad = "alpha beta gamma delta epsilon ".repeat(130); // ~4030 bytes
    let prev = null;
    for (let i = 1; i <= 25000; i++) {
      const id = `h${i}`;
      const line =
        makeMsg(id, prev, i === 24999 ? `NEEDLE_AT_END_OF_100MB ${pad}` : `turn ${i} ${pad}`) + "\n";
      fs.writeSync(fd, line);
      prev = id;
    }
    fs.closeSync(fd);
    const fileSizeMB = (fs.statSync(hugeFile).size / (1024 * 1024)).toFixed(1);

    const rssBefore = process.memoryUsage().rss;
    const t0 = performance.now();
    const idx = new LogIndex({ dbPath: path.join(tmpRoot, "e1a.sqlite"), sessionsDir: sDir });
    const summary = idx.syncAll();
    const dt = performance.now() - t0;
    const rssAfter = process.memoryUsage().rss;
    const hits = idx.search({ query: "NEEDLE_AT_END_OF_100MB" });
    const stats = idx.getStats();
    console.log(
      `100MB file (${fileSizeMB} MB, 25,000 turns): synced ok, errors=${summary.errors.length}, turns=${stats.turnCount}, fts=${stats.ftsTurnCount}, needleFound=${hits.length === 1}, duration=${dt.toFixed(0)} ms, RSS=${(rssBefore / 1048576).toFixed(0)}MB -> ${(rssAfter / 1048576).toFixed(0)}MB (delta +${((rssAfter - rssBefore) / 1048576).toFixed(0)}MB)`,
    );
    idx.close();
    // Free disk space early
    fs.rmSync(sDir, { recursive: true, force: true });
    fs.rmSync(path.join(tmpRoot, "e1a.sqlite"), { force: true });
    fs.rmSync(path.join(tmpRoot, "e1a.sqlite-wal"), { force: true });
    fs.rmSync(path.join(tmpRoot, "e1a.sqlite-shm"), { force: true });
  }

  // ---------- E.1b: Single 10MB Line + UTF-8 Boundary Splits ----------
  console.log("\n=== E.1b Single 10MB Line & UTF-8 Boundary Splits ===");
  {
    const sDir = path.join(tmpRoot, "e1b-sessions");
    const pDir = path.join(sDir, "--tenmb--");
    fs.mkdirSync(pDir, { recursive: true });
    const tenMbFile = path.join(pDir, "2026-01-01T00-00-00-000Z_ten-mb.jsonl");
    // Build a ~10MB single line with 3-byte UTF-8 CJK chars straddling the 4MiB readWindow cap
    // JSON prefix length + repeating 3-byte char '漢' (U+6F22 = E6 BC A2 in UTF-8)
    const bigLineContent = "漢".repeat(3_500_000) + " TAIL_MARKER_10MB"; // ~10.5 MB UTF-8
    const line1 = makeMsg("m1", null, bigLineContent);
    // Build a line with 4-byte emoji '😀' straddling the 256KB MAX_CONTENT_CHARS tail boundary
    // '😀' is 2 UTF-16 code units. Make length EVEN with emojis at odd offsets so tail slice splits a surrogate pair!
    const emojiLineContent = "x" + "😀".repeat(MAX_CONTENT_CHARS / 2 + 10) + "y";
    const line2 = makeMsg("m2", "m1", emojiLineContent);
    fs.writeFileSync(tenMbFile, makeHeader("ten-mb") + "\n" + line1 + "\n" + line2 + "\n", "utf8");

    const idx = new LogIndex({ dbPath: path.join(tmpRoot, "e1b.sqlite"), sessionsDir: sDir });
    const t0 = performance.now();
    const s = idx.syncAll();
    const dt = performance.now() - t0;
    const hit = idx.search({ query: "TAIL_MARKER_10MB" });
    // Read line 1 via readWindow with maxCharsPerLine=64000 -> reads up to MAX_LINE_BYTES (4 MiB)
    const win1 = idx.readWindow({ sessionId: "ten-mb", fromSeq: 1, toSeq: 1, maxCharsPerLine: 64000 });
    // Also inspect raw 4MiB slice truncation for U+FFFD
    const rawReadCap = 4 << 20;
    const line1Buf = Buffer.from(line1 + "\n", "utf8");
    const sliced4MiB = line1Buf.subarray(0, rawReadCap).toString("utf8");
    const hasReplacementCharAt4MiB = sliced4MiB.includes("\uFFFD");

    // Check line 2 in DB for U+FFFD replacement caused by truncateContent() splitting a UTF-16 surrogate pair
    const directTrunc = truncateContent(emojiLineContent);
    const directLoneSurrogate = hasLoneSurrogate(directTrunc);
    const row2 = idx.query("SELECT content_text FROM turns WHERE session_id = 'ten-mb' AND seq = 2");
    const text2 = String(row2.rows[0]?.content_text ?? "");
    const fffdInDbFromTrunc = text2.startsWith("\uFFFD");

    // Check readWindow maxCharsPerLine slicing on emoji string
    const win2 = idx.readWindow({ sessionId: "ten-mb", fromSeq: 2, toSeq: 2, maxCharsPerLine: 201 });
    const loneSurrogateInRead = hasLoneSurrogate(win2.lines[0]?.verbatim ?? "");

    console.log(
      `10MB single line (${(line1Buf.length / 1048576).toFixed(1)} MB): indexed ok=${s.errors.length === 0}, tailFound=${hit.length === 1}, duration=${dt.toFixed(0)}ms, readWindow.truncated=${win1.lines[0]?.truncated}`,
    );
    console.log(
      `UTF-8 3-byte char split at 4 MiB MAX_LINE_BYTES boundary produces U+FFFD: ${hasReplacementCharAt4MiB}`,
    );
    console.log(
      `UTF-16 surrogate pair split at 256KB truncateContent(): loneSurrogate=${directLoneSurrogate}, stored as U+FFFD in DB=${fffdInDbFromTrunc}`,
    );
    console.log(
      `UTF-16 surrogate pair split at readWindow maxCharsPerLine produces lone surrogate: ${loneSurrogateInRead}`,
    );

    // Incremental partial multi-byte UTF-8 write test
    const partFile = path.join(pDir, "2026-01-01T00-01-00-000Z_partial-utf8.jsonl");
    const fullPart =
      makeHeader("partial-utf8") +
      "\n" +
      makeMsg("p1", null, "hello 🌍🌎🌏 world") +
      "\n";
    const fullBuf = Buffer.from(fullPart, "utf8");
    // Split right inside the 4-byte emoji 🌍
    const emojiOffset = fullBuf.indexOf(Buffer.from("🌍", "utf8")) + 2;
    fs.writeFileSync(partFile, fullBuf.subarray(0, emojiOffset));
    idx.syncAll();
    const beforeComplete = idx.query("SELECT count(*) AS n FROM turns WHERE session_id='partial-utf8'").rows[0]?.n;
    // Now append remaining bytes
    fs.appendFileSync(partFile, fullBuf.subarray(emojiOffset));
    idx.syncAll();
    const afterComplete = idx.query("SELECT content_text FROM turns WHERE session_id='partial-utf8'").rows[0]?.content_text;
    console.log(
      `Incremental partial UTF-8 mid-emoji write: turnsBefore=${beforeComplete}, afterComplete=${JSON.stringify(afterComplete)} (clean=${afterComplete === "hello 🌍🌎🌏 world"})`,
    );

    idx.close();
  }

  // ---------- E.1c: BOM, CRLF, Null Bytes, Invalid JSON Mid-File, Partial No-Newline ----------
  console.log("\n=== E.1c BOM, CRLF, Null Bytes, Invalid JSON, No-Newline Append ===");
  {
    const sDir = path.join(tmpRoot, "e1c-sessions");
    const pDir = path.join(sDir, "--edge--");
    fs.mkdirSync(pDir, { recursive: true });

    // 1) UTF-8 BOM file
    const bomFile = path.join(pDir, "2026-01-01T00-00-00-000Z_bom-file.jsonl");
    const bomPayload =
      "\uFEFF" +
      makeHeader("explicit-bom-header-id", { cwd: "/expected/bom/cwd", version: 3 }) +
      "\n" +
      makeMsg("b1", null, "bom content searchable") +
      "\n";
    fs.writeFileSync(bomFile, bomPayload, "utf8");

    // 2) CRLF file
    const crlfFile = path.join(pDir, "2026-01-01T00-00-00-000Z_crlf-file.jsonl");
    const crlfPayload =
      makeHeader("crlf-sess") + "\r\n" + makeMsg("c1", null, "crlf content searchable") + "\r\n";
    fs.writeFileSync(crlfFile, crlfPayload, "utf8");

    // 3) Null bytes (raw \x00 line + JSON-escaped \u0000 line)
    const nulFile = path.join(pDir, "2026-01-01T00-00-00-000Z_nul-file.jsonl");
    const nulPayload =
      makeHeader("nul-sess") +
      "\n" +
      '{"type":"message","id":"n1","parentId":null,"message":{"role":"user","content":"raw\x00null"}}\n' +
      '{"type":"message","id":"n2","parentId":null,"message":{"role":"user","content":"escaped\\u0000AFTER_NUL_TOKEN"}}\n' +
      makeMsg("n3", "n2", "valid after null") +
      "\n";
    fs.writeFileSync(nulFile, nulPayload, "utf8");

    // 4) Invalid JSON mid-file
    const badJsonFile = path.join(pDir, "2026-01-01T00-00-00-000Z_badjson-file.jsonl");
    const badJsonPayload =
      makeHeader("badjson-sess") +
      "\n" +
      makeMsg("j1", null, "before corrupt line") +
      "\n" +
      "{this is not valid json at all\n" +
      "[]\n" +
      "42\n" +
      makeMsg("j2", "j1", "after corrupt line") +
      "\n";
    fs.writeFileSync(badJsonFile, badJsonPayload, "utf8");

    // 5) Valid trailing line WITHOUT newline, then later \n + next line appended
    const noNlFile = path.join(pDir, "2026-01-01T00-00-00-000Z_nonl-file.jsonl");
    fs.writeFileSync(noNlFile, makeHeader("nonl-sess") + "\n" + makeMsg("nn1", null, "first line no newline"), "utf8");

    const idx = new LogIndex({ dbPath: path.join(tmpRoot, "e1c.sqlite"), sessionsDir: sDir });
    const s1 = idx.syncAll();

    // Check BOM
    const bomSess = idx.query("SELECT id, cwd, version FROM sessions WHERE file_path = ?", 10, [bomFile]).rows[0];
    console.log(
      `[BOM] expected id='explicit-bom-header-id', cwd='/expected/bom/cwd', version=3 -> actual: ${JSON.stringify(bomSess)}`,
    );

    // Check CRLF
    const crlfWin = idx.readWindow({ sessionId: "crlf-sess" });
    const crlfHasTrailingCR = crlfWin.lines[0]?.verbatim.endsWith("\r");
    console.log(`[CRLF] indexed ok, readWindow verbatim endsWith('\\r'): ${crlfHasTrailingCR}`);

    // Check Null bytes
    const nulRows = idx.query("SELECT seq, entry_id, content_text FROM turns WHERE session_id = 'nul-sess'").rows;
    const nulSearch = idx.search({ query: "AFTER_NUL_TOKEN" });
    console.log(
      `[NUL] rows=${nulRows.length}, escaped \\u0000 content=${JSON.stringify(nulRows[0]?.content_text)}, AFTER_NUL_TOKEN searchable=${nulSearch.length > 0}`,
    );

    // Check Invalid JSON mid-file
    const badRows = idx.query("SELECT seq, entry_id, content_text FROM turns WHERE session_id = 'badjson-sess'").rows;
    const badWin = idx.readWindow({ sessionId: "badjson-sess", fromSeq: 1, toSeq: 10 });
    console.log(
      `[Invalid JSON mid-file] indexed turns=${badRows.length} (seqs=${badRows.map((r) => r.seq)}), readWindow verbatim lines=${badWin.lines.length} (j2 intact=${badWin.lines[1]?.verbatim.includes("after corrupt line")})`,
    );

    // Check no-newline append seq drift
    fs.appendFileSync(noNlFile, "\n" + makeMsg("nn2", "nn1", "second line after newline") + "\n", "utf8");
    idx.syncAll();
    const noNlRows = idx.query("SELECT seq, entry_id FROM turns WHERE session_id = 'nonl-sess' ORDER BY seq").rows;
    console.log(
      `[No-newline append] seqs=${JSON.stringify(noNlRows)} (expected seq 1 & 2; seq gap if empty \\n incremented seq!)`,
    );

    idx.close();
  }

  // ---------- E.2: Concurrency (2 Processes) ----------
  console.log("\n=== E.2 Concurrency (Two Child Processes) ===");
  {
    const sDir = path.join(tmpRoot, "e2-sessions");
    const pDir = path.join(sDir, "--conc--");
    fs.mkdirSync(pDir, { recursive: true });
    for (let f = 0; f < 30; f++) {
      const lines = [makeHeader(`conc-${f}`)];
      for (let t = 1; t <= 20; t++) {
        lines.push(makeMsg(`c${f}-${t}`, t === 1 ? null : `c${f}-${t - 1}`, `session ${f} turn ${t} concurrent data`));
      }
      fs.writeFileSync(
        path.join(pDir, `2026-01-01T00-00-${String(f).padStart(2, "0")}-000Z_conc-${f}.jsonl`),
        lines.join("\n") + "\n",
        "utf8",
      );
    }

    const indexerUrl = new URL("../../../src/indexer.ts", import.meta.url).href;
    const workerScript = path.join(tmpRoot, "worker.mjs");
    fs.writeFileSync(
      workerScript,
      `
import { LogIndex } from ${JSON.stringify(indexerUrl)};
const [dbPath, sessionsDir] = process.argv.slice(2);
const idx = new LogIndex({ dbPath, sessionsDir });
try {
  const s = idx.syncAll();
  const stats = idx.getStats();
  console.log(JSON.stringify({ ok: true, discovered: s.discovered, errors: s.errors, sessions: stats.sessionCount, turns: stats.turnCount }));
} catch (e) {
  console.log(JSON.stringify({ ok: false, error: e.message }));
} finally {
  idx.close();
}
`,
      "utf8",
    );

    const runWorker = (db) =>
      new Promise((resolve) => {
        const child = spawn(process.execPath, [workerScript, db, sDir], { stdio: ["ignore", "pipe", "pipe"] });
        let out = "";
        let err = "";
        child.stdout.on("data", (d) => (out += d));
        child.stderr.on("data", (d) => (err += d));
        child.on("close", (code) => {
          try {
            resolve({ code, ...JSON.parse(out.trim()), stderr: err.trim() });
          } catch {
            resolve({ code, rawOut: out.trim(), stderr: err.trim() });
          }
        });
      });

    // (a) Separate DBs
    const [sep1, sep2] = await Promise.all([
      runWorker(path.join(tmpRoot, "conc-sep-1.sqlite")),
      runWorker(path.join(tmpRoot, "conc-sep-2.sqlite")),
    ]);
    console.log(
      `Two processes -> SEPARATE DBs: p1=(ok=${sep1.ok}, turns=${sep1.turns}, errs=${sep1.errors?.length}), p2=(ok=${sep2.ok}, turns=${sep2.turns}, errs=${sep2.errors?.length})`,
    );

    // (b) Same DB path — cold start (neither DB exists yet)
    {
      const sharedDb = path.join(tmpRoot, `conc-shared-cold.sqlite`);
      const [sh1, sh2] = await Promise.all([runWorker(sharedDb), runWorker(sharedDb)]);
      const checkIdx = new LogIndex({ dbPath: sharedDb, sessionsDir: sDir });
      const integrity = checkIdx.query("SELECT * FROM pragma_integrity_check").rows[0]?.integrity_check;
      const finalTurns = Number(checkIdx.query("SELECT count(*) AS n FROM turns").rows[0]?.n ?? -1);
      const dupSeqs = Number(
        checkIdx.query(
          "SELECT count(*) AS n FROM (SELECT session_id, seq, count(*) AS c FROM turns GROUP BY session_id, seq HAVING c > 1)",
        ).rows[0]?.n ?? -1,
      );
      checkIdx.close();
      console.log(
        `Two processes -> SAME DB (cold start): p1=(ok=${sh1.ok}, errs=${sh1.errors?.length ?? sh1.error}), p2=(ok=${sh2.ok}, errs=${sh2.errors?.length ?? sh2.error}) | final: integrity=${integrity}, turns=${finalTurns} (expected 600), dupSeqs=${dupSeqs}`,
      );
    }

    // (c) Same DB path — warm DB already initialized (two Pi instances running concurrently)
    for (let trial = 1; trial <= 3; trial++) {
      const sharedDb = path.join(tmpRoot, `conc-shared-warm-${trial}.sqlite`);
      // Pre-initialize empty DB schema
      const initIdx = new LogIndex({ dbPath: sharedDb, sessionsDir: sDir });
      initIdx.open();
      initIdx.close();

      const [sh1, sh2] = await Promise.all([runWorker(sharedDb), runWorker(sharedDb)]);
      const checkIdx = new LogIndex({ dbPath: sharedDb, sessionsDir: sDir });
      let integrity = "N/A";
      let finalTurns = -1;
      let dupSeqs = -1;
      try {
        const r = checkIdx.query("SELECT * FROM pragma_integrity_check");
        integrity = r.rows[0]?.integrity_check ?? r.error;
        finalTurns = Number(checkIdx.query("SELECT count(*) AS n FROM turns").rows[0]?.n ?? -1);
        dupSeqs = Number(
          checkIdx.query(
            "SELECT count(*) AS n FROM (SELECT session_id, seq, count(*) AS c FROM turns GROUP BY session_id, seq HAVING c > 1)",
          ).rows[0]?.n ?? -1,
        );
      } catch (e) {
        integrity = `ERROR: ${e.message}`;
      }
      checkIdx.close();
      console.log(
        `Two processes -> SAME DB (warm trial ${trial}): p1=(ok=${sh1.ok}, errs=${sh1.errors?.length ?? sh1.error}), p2=(ok=${sh2.ok}, errs=${sh2.errors?.length ?? sh2.error}) | final: integrity=${integrity}, turns=${finalTurns} (expected 600), dupSeqs=${dupSeqs}`,
      );
      if (sh1.errors?.length) console.log(`  p1 sample err: ${sh1.errors[0].error}`);
      if (sh2.errors?.length) console.log(`  p2 sample err: ${sh2.errors[0].error}`);
    }
  }

  // ---------- E.3: Schema-Version Migration & Corrupt DB ----------
  console.log("\n=== E.3 Schema Migration & Corrupt DB Recovery ===");
  {
    const sDir = path.join(tmpRoot, "e3-sessions");
    const pDir = path.join(sDir, "--mig--");
    fs.mkdirSync(pDir, { recursive: true });
    fs.writeFileSync(
      path.join(pDir, "2026-01-01T00-00-00-000Z_mig-1.jsonl"),
      makeHeader("mig-1") + "\n" + makeMsg("m1", null, "migration test turn") + "\n",
      "utf8",
    );

    // (a) Old schema v1 WITH index_meta = '1'
    const v1DbPath = path.join(tmpRoot, "old-v1.sqlite");
    {
      const db = new DatabaseSync(v1DbPath);
      db.exec(`
        CREATE TABLE sessions (id TEXT PRIMARY KEY, file_path TEXT NOT NULL);
        CREATE TABLE turns (rowid INTEGER PRIMARY KEY, session_id TEXT, content_text TEXT);
        CREATE TABLE files (path TEXT PRIMARY KEY, size INTEGER);
        CREATE TABLE index_meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO index_meta VALUES ('schema_version', '1');
      `);
      db.close();
    }
    const idxV1 = new LogIndex({ dbPath: v1DbPath, sessionsDir: sDir });
    const v1Sync = idxV1.syncAll();
    console.log(
      `[E.3a Old v1 DB with index_meta='1'] clean rebuild ok=${v1Sync.errors.length === 0}, turns=${idxV1.getStats().turnCount}`,
    );
    idxV1.close();

    // (b) Old/broken schema DB WITHOUT index_meta row (e.g. interrupted init or pre-meta DB)
    const noMetaDbPath = path.join(tmpRoot, "old-nometa.sqlite");
    {
      const db = new DatabaseSync(noMetaDbPath);
      db.exec(`
        CREATE TABLE sessions (id TEXT PRIMARY KEY, file_path TEXT NOT NULL);
        CREATE TABLE turns (rowid INTEGER PRIMARY KEY, session_id TEXT, content_text TEXT);
        CREATE TABLE files (path TEXT PRIMARY KEY, size INTEGER);
      `);
      db.close();
    }
    const idxNoMeta = new LogIndex({ dbPath: noMetaDbPath, sessionsDir: sDir });
    try {
      const s = idxNoMeta.syncAll();
      console.log(`[E.3b Old schema DB missing index_meta] syncAll succeeded?! turns=${s.turnsAdded}, errors=${JSON.stringify(s.errors)}`);
    } catch (e) {
      console.log(`[E.3b Old schema DB missing index_meta] CRASHED instead of rebuilding: ${e.message}`);
    }
    idxNoMeta.close();

    // (c) Corrupt index DB (garbage bytes)
    const corruptDbPath = path.join(tmpRoot, "corrupt.sqlite");
    fs.writeFileSync(corruptDbPath, "THIS IS NOT A VALID SQLITE DATABASE FILE - CORRUPTED GARBAGE BYTES!");
    const idxCorrupt = new LogIndex({ dbPath: corruptDbPath, sessionsDir: sDir });
    const handlers = createToolHandlers(idxCorrupt);
    const listErr = await handlers.sessions_list({});
    const searchErr = await handlers.sessions_search({ query: "migration" });
    const rebuildOutcome = await handleLogMemoryCommand(idxCorrupt, "rebuild");
    console.log(`[E.3c Corrupt DB] sessions_list: isError=${listErr.isError} (${listErr.content[0].text})`);
    console.log(`[E.3c Corrupt DB] sessions_search: isError=${searchErr.isError} (${searchErr.content[0].text})`);
    console.log(`[E.3c Corrupt DB] /log-memory rebuild: level=${rebuildOutcome.level} (${rebuildOutcome.message})`);
    idxCorrupt.close();
  }
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
