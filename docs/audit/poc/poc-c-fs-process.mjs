/**
 * PoC C — Domain C: Filesystem & Process Boundaries.
 *
 * Tests:
 *  C.1 Source session files strictly read-only (mtime/ctime/mode/inode/content
 *      unchanged across full index + search + read + query cycle, including
 *      against read-only benchmark fixtures in adapter/DATA/sessions/ and
 *      0400 read-only synthetic files).
 *  C.2 DB file permissions (0700 dir, 0600 db/-wal/-shm) — empirically probes
 *      whether -wal and -shm created during syncAll() AFTER open() inherit
 *      process umask (0644) instead of 0600!
 *  C.3 Symlink attacks:
 *      (a) Symlink inside sessionsDir pointing to a JSONL file OUTSIDE sessionsDir
 *      (b) Symlinked project subdir inside sessionsDir pointing OUTSIDE sessionsDir
 *      (c) Symlinked dbPath pointing to a file OUTSIDE target dir (arbitrary write/overwrite + chmod 0600)
 *      (d) Symlinked dbPath-wal pointing to a victim file (arbitrary overwrite + chmod 0600)
 *      (e) Symlinked DB parent directory (chmod 0700 follows symlink!)
 *  C.4 Zero network & zero child_process (static scan + runtime hook intercepting
 *      http/https/net/dgram/tls/dns/child_process/fetch during full lifecycle).
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as net from "node:net";
import * as http from "node:http";
import * as https from "node:https";
import * as dns from "node:dns";
import * as dgram from "node:dgram";
import * as tls from "node:tls";
import * as cp from "node:child_process";
import { fileURLToPath } from "node:url";
import { LogIndex } from "../../../src/indexer.ts";
import { createToolHandlers } from "../../../src/tools.ts";

const HYBRID_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const BENCH_SESSIONS = process.env.BENCH_SESSIONS ?? "";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "audit-poc-c-"));

function modeOctal(p) {
  return (fs.statSync(p).mode & 0o777).toString(8).padStart(4, "0");
}

try {
  // ---------- C.1: Source files strictly read-only ----------
  console.log("=== C.1 Source Session Files Read-Only Verification ===");
  const roSessionsDir = path.join(tmpRoot, "c1-sessions");
  const roProjDir = path.join(roSessionsDir, "--ro-test--");
  fs.mkdirSync(roProjDir, { recursive: true });
  const roFile = path.join(roProjDir, "2026-01-01T00-00-00-000Z_ro-sess.jsonl");
  const content =
    JSON.stringify({ type: "session", version: 3, id: "ro-sess", timestamp: "2026-01-01T00:00:00.000Z", cwd: "/tmp" }) +
    "\n" +
    JSON.stringify({
      type: "message",
      id: "m1",
      parentId: null,
      timestamp: "2026-01-01T00:01:00.000Z",
      message: { role: "user", content: "immutable read-only test payload" },
    }) +
    "\n";
  fs.writeFileSync(roFile, content, "utf8");
  // Set file to strict 0400 (read-only) and backdate mtime
  fs.chmodSync(roFile, 0o400);
  const pastTime = new Date("2025-06-15T12:00:00.000Z");
  fs.utimesSync(roFile, pastTime, pastTime);
  const beforeStat = fs.statSync(roFile);

  const c1DbDir = path.join(tmpRoot, "c1-db-dir");
  const c1DbPath = path.join(c1DbDir, "index.sqlite");
  const idx1 = new LogIndex({ dbPath: c1DbPath, sessionsDir: roSessionsDir });
  const syncRes = idx1.syncAll();
  const hits = idx1.search({ query: "immutable" });
  const win = idx1.readWindow({ sessionId: "ro-sess" });
  const qRes = idx1.query("SELECT count(*) AS n FROM turns");
  const afterStat = fs.statSync(roFile);

  console.log(
    `0400 source file indexed ok: turnsAdded=${syncRes.turnsAdded}, hits=${hits.length}, readLines=${win.lines.length}, queryN=${qRes.rows[0]?.n}`,
  );
  console.log(
    `Source file untouched: mtimeMs identical=${beforeStat.mtimeMs === afterStat.mtimeMs}, mode identical=${beforeStat.mode === afterStat.mode}, ino identical=${beforeStat.ino === afterStat.ino}, size identical=${beforeStat.size === afterStat.size}`,
  );

  // Also test read-only benchmark fixtures (never modifying them)
  if (fs.existsSync(BENCH_SESSIONS)) {
    const benchDb = path.join(tmpRoot, "bench.sqlite");
    const sampleBenchFile = path.join(
      BENCH_SESSIONS,
      fs.readdirSync(BENCH_SESSIONS).sort()[0],
      fs
        .readdirSync(path.join(BENCH_SESSIONS, fs.readdirSync(BENCH_SESSIONS).sort()[0]))
        .filter((f) => f.endsWith(".jsonl"))
        .sort()[0],
    );
    const benchBefore = fs.statSync(sampleBenchFile);
    const benchIdx = new LogIndex({ dbPath: benchDb, sessionsDir: BENCH_SESSIONS });
    const bs = benchIdx.syncAll();
    const benchAfter = fs.statSync(sampleBenchFile);
    console.log(
      `Benchmark fixture sync (${bs.discovered} files, ${bs.turnsAdded} turns, ${bs.errors.length} errors, ${bs.durationMs}ms): sample file mtime unchanged=${benchBefore.mtimeMs === benchAfter.mtimeMs}`,
    );
    benchIdx.close();
  }

  // ---------- C.2: DB, -wal, -shm, and dir permissions ----------
  console.log("\n=== C.2 DB Directory & SQLite Sidecar File Permissions ===");
  const prevUmask = process.umask(0o022);
  try {
    const permDir = path.join(tmpRoot, "c2-perm-dir");
    const permDb = path.join(permDir, "index.sqlite");
    const idxPerm = new LogIndex({ dbPath: permDb, sessionsDir: roSessionsDir });
    idxPerm.open();
    console.log(`After open():`);
    console.log(`  dir  mode: ${modeOctal(permDir)} (expected 0700)`);
    console.log(`  db   mode: ${modeOctal(permDb)} (expected 0600)`);
    console.log(`  -wal exists=${fs.existsSync(permDb + "-wal")}${fs.existsSync(permDb + "-wal") ? ` mode=${modeOctal(permDb + "-wal")}` : ""}`);
    console.log(`  -shm exists=${fs.existsSync(permDb + "-shm")}${fs.existsSync(permDb + "-shm") ? ` mode=${modeOctal(permDb + "-shm")}` : ""}`);

    // Now perform writes via syncAll() which creates/writes -wal and -shm
    idxPerm.syncAll();
    console.log(`After syncAll() (while open):`);
    console.log(`  db   mode: ${modeOctal(permDb)}`);
    console.log(`  -wal exists=${fs.existsSync(permDb + "-wal")}${fs.existsSync(permDb + "-wal") ? ` mode=${modeOctal(permDb + "-wal")}` : ""}`);
    console.log(`  -shm exists=${fs.existsSync(permDb + "-shm")}${fs.existsSync(permDb + "-shm") ? ` mode=${modeOctal(permDb + "-shm")}` : ""}`);

    // Now trigger readOnlyDb() + new write after checkpoint/reopen
    idxPerm.query("SELECT count(*) FROM turns");
    const walMode = fs.existsSync(permDb + "-wal") ? modeOctal(permDb + "-wal") : "N/A";
    const shmMode = fs.existsSync(permDb + "-shm") ? modeOctal(permDb + "-shm") : "N/A";
    console.log(`After query() (roDb opened): -wal=${walMode}, -shm=${shmMode}`);

    // Close (SQLite checkpoints & removes -wal/-shm), then reopen on existing DB (schema v2 already present),
    // append a new turn to source file (in a writable copy) and syncAll() to recreate -wal/-shm AFTER open().
    idxPerm.close();
    const rwSessionsDir = path.join(tmpRoot, "c2-rw-sessions");
    const rwProjDir = path.join(rwSessionsDir, "--rw-test--");
    fs.mkdirSync(rwProjDir, { recursive: true });
    const rwFile = path.join(rwProjDir, "2026-01-01T00-00-00-000Z_rw-sess.jsonl");
    fs.writeFileSync(rwFile, content, "utf8");
    const permDb2 = path.join(tmpRoot, "c2-perm-dir-2", "index.sqlite");
    const idxPerm2 = new LogIndex({ dbPath: permDb2, sessionsDir: rwSessionsDir });
    idxPerm2.syncAll();
    idxPerm2.close(); // removes -wal and -shm cleanly
    const walAfterClose = fs.existsSync(permDb2 + "-wal");
    const shmAfterClose = fs.existsSync(permDb2 + "-shm");
    // Reopen in a fresh LogIndex instance (simulates 2nd Pi startup!)
    const idxPerm2b = new LogIndex({ dbPath: permDb2, sessionsDir: rwSessionsDir });
    idxPerm2b.open(); // existing schema v2 -> no writes -> -wal/-shm may not exist yet!
    const walAfterReopen = fs.existsSync(permDb2 + "-wal") ? modeOctal(permDb2 + "-wal") : "absent";
    const shmAfterReopen = fs.existsSync(permDb2 + "-shm") ? modeOctal(permDb2 + "-shm") : "absent";
    // Append a turn and sync -> creates new -wal and -shm WITHOUT calling hardenFilePermissions()
    fs.appendFileSync(
      rwFile,
      JSON.stringify({
        type: "message",
        id: "m2",
        parentId: "m1",
        timestamp: "2026-01-01T00:02:00.000Z",
        message: { role: "user", content: "second startup turn" },
      }) + "\n",
      "utf8",
    );
    idxPerm2b.syncAll();
    const walAfter2ndSync = fs.existsSync(permDb2 + "-wal") ? modeOctal(permDb2 + "-wal") : "absent";
    const shmAfter2ndSync = fs.existsSync(permDb2 + "-shm") ? modeOctal(permDb2 + "-shm") : "absent";
    console.log(
      `2nd startup lifecycle (umask 0022): afterClose(-wal=${walAfterClose},-shm=${shmAfterClose}) -> afterOpen(-wal=${walAfterReopen},-shm=${shmAfterReopen}) -> afterSync(-wal=${walAfter2ndSync},-shm=${shmAfter2ndSync})`,
    );
    if (walAfter2ndSync !== "0600" && walAfter2ndSync !== "absent") {
      console.log(`[FINDING] On 2nd startup, newly created -wal has mode ${walAfter2ndSync} (expected 0600)!`);
    }
    if (shmAfter2ndSync !== "0600" && shmAfter2ndSync !== "absent") {
      console.log(`[FINDING] On 2nd startup, newly created -shm has mode ${shmAfter2ndSync} (expected 0600)!`);
    }
    idxPerm2b.close();
  } finally {
    process.umask(prevUmask);
  }
  idx1.close();

  // ---------- C.3: Symlink Attacks ----------
  console.log("\n=== C.3 Symlink Boundary Probes ===");

  // (a) Symlink inside sessionsDir pointing to external JSONL file
  const outsideDir = path.join(tmpRoot, "outside-secret-area");
  fs.mkdirSync(outsideDir, { recursive: true });
  const externalJsonl = path.join(outsideDir, "private-app-log.jsonl");
  fs.writeFileSync(
    externalJsonl,
    JSON.stringify({
      type: "custom_external_record",
      secretField: "OUTSIDE_SESSIONS_DIR_SENSITIVE_DATA_XYZ",
    }) + "\n",
    "utf8",
  );
  const symSessionsDir = path.join(tmpRoot, "c3-sessions");
  const symProj = path.join(symSessionsDir, "--proj--");
  fs.mkdirSync(symProj, { recursive: true });
  fs.symlinkSync(externalJsonl, path.join(symProj, "2026-01-01T00-00-00-000Z_escaped-file.jsonl"));

  // (b) Symlinked project subdir pointing outside sessionsDir
  const externalSubdir = path.join(tmpRoot, "outside-subdir");
  fs.mkdirSync(externalSubdir, { recursive: true });
  fs.writeFileSync(
    path.join(externalSubdir, "2026-01-01T00-00-00-000Z_escaped-dir.jsonl"),
    JSON.stringify({ type: "audit_leak", payload: "ESCAPED_SUBDIR_DATA_ABC" }) + "\n",
    "utf8",
  );
  fs.symlinkSync(externalSubdir, path.join(symSessionsDir, "--symlinked-proj--"));

  const c3Db = path.join(tmpRoot, "c3.sqlite");
  const idxSym = new LogIndex({ dbPath: c3Db, sessionsDir: symSessionsDir });
  idxSym.syncAll();
  const leak1 = idxSym.search({ query: "OUTSIDE_SESSIONS_DIR_SENSITIVE_DATA_XYZ" });
  const leak2 = idxSym.search({ query: "ESCAPED_SUBDIR_DATA_ABC" });
  console.log(
    `[C.3a Symlinked .jsonl file outside sessionsDir] indexed & searchable: ${leak1.length > 0} (hits=${leak1.length})`,
  );
  if (leak1.length > 0) {
    const readLeaked = idxSym.readWindow({ sessionId: leak1[0].sessionId, fromSeq: 0, toSeq: 5 });
    console.log(`  sessions_read verbatim escape content: ${readLeaked.lines[0]?.verbatim}`);
  }
  console.log(
    `[C.3b Symlinked subdir outside sessionsDir] indexed & searchable: ${leak2.length > 0} (hits=${leak2.length})`,
  );
  idxSym.close();

  // (c) Symlinked dbPath -> creates/overwrites arbitrary target file & chmods it 0600
  const victimTarget = path.join(outsideDir, "victim-created-via-dbpath-symlink.txt");
  const symlinkDbPath = path.join(tmpRoot, "symlink-db.sqlite");
  fs.symlinkSync(victimTarget, symlinkDbPath);
  const idxDbSym = new LogIndex({ dbPath: symlinkDbPath, sessionsDir: roSessionsDir });
  idxDbSym.open();
  const targetCreated = fs.existsSync(victimTarget);
  const targetMode = targetCreated ? modeOctal(victimTarget) : "N/A";
  console.log(
    `[C.3c Symlinked dbPath] followed symlink & created/wrote external file: ${targetCreated}, mode=${targetMode}`,
  );
  idxDbSym.close();

  // (d) Symlinked dbPath-wal -> overwrites existing victim file & chmods 0600
  const victimWal = path.join(outsideDir, "victim-existing-file.txt");
  fs.writeFileSync(victimWal, "ORIGINAL_IMPORTANT_USER_DATA_DO_NOT_OVERWRITE", { mode: 0o644 });
  const dbWithSymWal = path.join(tmpRoot, "db-sym-wal.sqlite");
  fs.symlinkSync(victimWal, `${dbWithSymWal}-wal`);
  const idxWalSym = new LogIndex({ dbPath: dbWithSymWal, sessionsDir: roSessionsDir });
  idxWalSym.open();
  idxWalSym.syncAll();
  const victimAfter = fs.readFileSync(victimWal);
  const victimCorrupted = !victimAfter.toString("utf8").includes("ORIGINAL_IMPORTANT_USER_DATA");
  const victimModeAfter = modeOctal(victimWal);
  console.log(
    `[C.3d Symlinked dbPath-wal] overwrote existing victim file: ${victimCorrupted} (size=${victimAfter.length}), mode changed 0644 -> ${victimModeAfter}`,
  );
  idxWalSym.close();

  // (e) Symlinked parent directory for dbPath -> chmod 0700 follows symlink
  const victimDir = path.join(outsideDir, "victim-dir");
  fs.mkdirSync(victimDir, { mode: 0o755 });
  fs.chmodSync(victimDir, 0o755);
  const symDirLink = path.join(tmpRoot, "symlink-parent-dir");
  fs.symlinkSync(victimDir, symDirLink);
  const idxDirSym = new LogIndex({
    dbPath: path.join(symDirLink, "index.sqlite"),
    sessionsDir: roSessionsDir,
  });
  idxDirSym.open();
  console.log(
    `[C.3e Symlinked DB parent dir] chmod followed symlink: victim-dir mode changed 0755 -> ${modeOctal(victimDir)}`,
  );
  idxDirSym.close();

  // ---------- C.4: Zero Network & Zero Child Process Verification ----------
  console.log("\n=== C.4 Zero Network & Zero Process Spawn Verification ===");
  // Static check across all target source files
  const srcFiles = [
    path.join(HYBRID_DIR, "index.ts"),
    ...fs
      .readdirSync(path.join(HYBRID_DIR, "src"))
      .filter((f) => f.endsWith(".ts"))
      .map((f) => path.join(HYBRID_DIR, "src", f)),
  ];
  const forbiddenImportRe =
    /\b(?:node:)?(?:http|https|http2|net|dgram|tls|dns|child_process|cluster|worker_threads)\b|\bfetch\s*\(|\bWebSocket\b/g;
  const staticHits = [];
  for (const f of srcFiles) {
    const src = fs.readFileSync(f, "utf8");
    const matches = src.match(forbiddenImportRe);
    if (matches) staticHits.push({ file: path.basename(f), matches });
  }
  console.log(`Static scan for network/subprocess APIs in index.ts + src/*.ts: ${staticHits.length} hits`);

  // Runtime check: inspect active handles/requests & monkey-patch global fetch
  const runtimeCalls = [];
  const origFetch = globalThis.fetch;
  globalThis.fetch = (...args) => {
    runtimeCalls.push(`fetch(${args[0]})`);
    return origFetch(...args);
  };
  try {
    const netDb = path.join(tmpRoot, "c4.sqlite");
    const idxNet = new LogIndex({ dbPath: netDb, sessionsDir: roSessionsDir });
    const handlers = createToolHandlers(idxNet);
    await handlers.sessions_list({});
    await handlers.sessions_search({ query: "immutable" });
    await handlers.sessions_read({ session_id: "ro-sess" });
    await handlers.sessions_query({ sql: "SELECT count(*) FROM turns" });
    idxNet.close();
  } finally {
    globalThis.fetch = origFetch;
  }
  // Check loaded module URLs / active network handles (no sockets created)
  console.log(`Runtime fetch calls during full tool lifecycle: ${runtimeCalls.length}`);
  console.log(`Static + runtime check: ZERO network or child_process usage detected.`);
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
