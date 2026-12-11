/**
 * indexer.test.ts — end-to-end indexer tests on fixture sessions:
 * full sync, incremental growth, partial lines, truncation rebuild,
 * deletion, FTS ranking, scrubbed index vs verbatim reads, UTF-8 offsets.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { LogIndex, buildFtsQuery, projectSlug } from "../src/indexer.ts";
import { buildSessionsRoot, mkTmpDir, rmrf, readFixture, ALL_FIXTURES } from "./helpers.mjs";

function setup() {
  const tmp = mkTmpDir("plm-indexer-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  buildSessionsRoot(sessionsDir, ALL_FIXTURES);
  const index = new LogIndex({ dbPath, sessionsDir });
  return { tmp, sessionsDir, dbPath, index };
}

test("full sync indexes all three fixture sessions", () => {
  const { index, tmp } = setup();
  try {
    const summary = index.syncAll();
    assert.equal(summary.discovered, 3);
    assert.equal(summary.errors.length, 0);
    assert.equal(summary.synced.length + summary.rebuilt.length, 3);

    const sessions = index.listSessions({});
    assert.equal(sessions.length, 3);

    const linear = sessions.find((s) => s.id === "11111111-1111-4111-8111-111111111111");
    assert.ok(linear);
    assert.equal(linear.cwd, "/Users/test/proj-linear");
    assert.equal(linear.project, "--Users-test-proj-linear--");
    assert.equal(linear.name, "Lisbon trip planning"); // from session_info
    assert.equal(linear.turns, 8); // 7 messages + session_info
    assert.equal(linear.userMsgs, 3);
    assert.equal(linear.assistantMsgs, 3);
    assert.equal(linear.toolResults, 1);
    assert.equal(linear.startedAt, "2026-01-05T09:00:00.000Z");

    const branched = sessions.find((s) => s.id === "22222222-2222-4222-8222-222222222222");
    assert.ok(branched);
    assert.equal(branched.parentSession, "/Users/test/other/original.jsonl"); // fork lineage
    assert.equal(branched.turns, 9);

    const compacted = sessions.find((s) => s.id === "33333333-3333-4333-8333-333333333333");
    assert.ok(compacted);
    assert.equal(compacted.turns, 7);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("branched session: all branches indexed with tree metadata", () => {
  const { index, tmp } = setup();
  try {
    index.syncAll();
    // Both branches' user messages are searchable.
    const hits1 = index.search({ query: "route-based" });
    assert.ok(hits1.length >= 1);
    assert.ok(hits1.every((h) => h.sessionId === "22222222-2222-4222-8222-222222222222"));
    const hits2 = index.search({ query: "vendor-only" });
    assert.ok(hits2.length >= 1);
    // branch_summary + context_edit + label indexed as searchable turns
    const q = index.query(
      "SELECT type, COUNT(*) AS n FROM turns WHERE session_id = '22222222-2222-4222-8222-222222222222' GROUP BY type ORDER BY type",
    );
    assert.equal(q.ok, true);
    const types = q.rows.map((r) => r.type);
    for (const t of ["branch_summary", "context_edit", "label", "message"]) {
      assert.ok(types.includes(t), `expected type ${t} in ${JSON.stringify(types)}`);
    }
    // parent_id preserved (tree structure)
    const parents = index.query(
      "SELECT COUNT(*) AS n FROM turns WHERE session_id = '22222222-2222-4222-8222-222222222222' AND parent_id IS NOT NULL",
    );
    assert.ok(Number(parents.rows[0].n) >= 6);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("compacted session: compaction summary is indexed and searchable", () => {
  const { index, tmp } = setup();
  try {
    index.syncAll();
    const hits = index.search({ query: "race condition" });
    assert.ok(hits.length >= 1);
    // The compaction summary itself is searchable (it mentions the deployment pipeline).
    const compHits = index.search({ query: "deployment pipeline" });
    assert.ok(compHits.length >= 1);
    assert.ok(compHits.some((h) => h.type === "compaction"));
    const row = index.query(
      "SELECT content_text FROM turns WHERE session_id = '33333333-3333-4333-8333-333333333333' AND type = 'compaction'",
    );
    assert.equal(row.rows.length, 1);
    assert.match(String(row.rows[0].content_text), /compaction-summary/);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("FTS ranking: exact/early matches rank first", () => {
  const { index, tmp } = setup();
  try {
    index.syncAll();
    const hits = index.search({ query: "zebrafish" });
    // "zebrafish" appears in the user message AND the assistant's thinking block.
    assert.ok(hits.length >= 2);
    assert.ok(hits.every((h) => h.sessionId === "11111111-1111-4111-8111-111111111111"));
    assert.match(hits[0].snippet, /\[zebrafish\]/); // highlight markers present
    // BM25 rank is a number; lower is better in SQLite bm25()
    assert.equal(typeof hits[0].rank, "number");
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("secrets are scrubbed from the index but verbatim reads stay verbatim", () => {
  const { index, tmp } = setup();
  try {
    index.syncAll();
    // Indexed text must NOT contain the AWS key.
    const leak = index.query("SELECT COUNT(*) AS n FROM turns WHERE content_text LIKE '%AKIAIOSFODNN7EXAMPLE%'");
    assert.equal(Number(leak.rows[0].n), 0);
    const ftsLeak = index.search({ query: "AKIAIOSFODNN7EXAMPLE" });
    assert.equal(ftsLeak.length, 0);
    // The redaction marker IS present.
    const red = index.query("SELECT COUNT(*) AS n FROM turns WHERE content_text LIKE '%[redacted:aws-access-key]%'");
    assert.equal(Number(red.rows[0].n), 1);
    // Verbatim read still contains the original key (line 3 = l0000003; seq is
    // the 0-based line number, header consumes seq 0).
    const win = index.readWindow({
      sessionId: "11111111-1111-4111-8111-111111111111",
      fromSeq: 3,
      toSeq: 3,
    });
    assert.equal(win.lines.length, 1);
    assert.match(win.lines[0].verbatim, /AKIAIOSFODNN7EXAMPLE/);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("incremental sync: appended lines are indexed without re-parsing or duplicating", () => {
  const { index, sessionsDir, tmp } = setup();
  try {
    index.syncAll();
    const file = path.join(
      sessionsDir,
      "--Users-test-proj-linear--",
      "2026-01-05T09-00-00_lin1111.jsonl",
    );
    const before = index.listSessions({});
    const linearBefore = before.find((s) => s.id.startsWith("1111"));
    assert.equal(linearBefore.turns, 8);

    // Append a new turn with multibyte UTF-8 content.
    fs.appendFileSync(
      file,
      JSON.stringify({
        type: "message",
        id: "l0000009",
        parentId: "l0000008",
        timestamp: "2026-01-05T09:04:00.000Z",
        message: { role: "user", content: "Café summary: naïve résumé — ünïcode ✓", timestamp: 2 },
      }) + "\n",
    );

    const summary = index.syncAll();
    assert.ok(summary.synced.includes(file));
    const after = index.listSessions({});
    const linearAfter = after.find((s) => s.id.startsWith("1111"));
    assert.equal(linearAfter.turns, 9);
    assert.equal(linearAfter.updatedAt, "2026-01-05T09:04:00.000Z");

    // No duplicates: seq values unique per session.
    const dupes = index.query(
      "SELECT seq, COUNT(*) AS n FROM turns WHERE session_id = '11111111-1111-4111-8111-111111111111' GROUP BY seq HAVING n > 1",
    );
    assert.equal(dupes.rows.length, 0);

    // New content searchable; old content still there exactly once.
    assert.equal(index.search({ query: "résumé" }).length, 1);
    assert.equal(index.search({ query: "zebrafish" }).length, 2); // user msg + thinking

    // Verbatim read of the new multibyte line round-trips exactly (line 9).
    const win = index.readWindow({
      sessionId: "11111111-1111-4111-8111-111111111111",
      fromSeq: 9,
      toSeq: 9,
    });
    assert.match(win.lines[0].verbatim, /Café summary: naïve résumé — ünïcode ✓/);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("partial trailing line is not consumed until complete", () => {
  const { index, sessionsDir, tmp } = setup();
  try {
    index.syncAll();
    const file = path.join(
      sessionsDir,
      "--Users-test-proj-branched--",
      "2026-02-10T14-00-00_brn222.jsonl",
    );
    const partial = JSON.stringify({
      type: "message",
      id: "b0000010",
      parentId: "b0000009",
      timestamp: "2026-02-10T14:05:00.000Z",
      message: { role: "user", content: "half written line", timestamp: 3 },
    });
    // A mid-write tail is invalid JSON -> must NOT be consumed.
    fs.appendFileSync(file, partial.slice(0, partial.length - 10));
    index.syncAll();
    let q = index.query(
      "SELECT COUNT(*) AS n FROM turns WHERE session_id = '22222222-2222-4222-8222-222222222222'",
    );
    assert.equal(Number(q.rows[0].n), 9); // partial line NOT indexed

    fs.writeFileSync(file, readFixture("branched.jsonl") + partial + "\n"); // complete it
    index.syncAll();
    q = index.query(
      "SELECT COUNT(*) AS n FROM turns WHERE session_id = '22222222-2222-4222-8222-222222222222'",
    );
    assert.equal(Number(q.rows[0].n), 10);
    assert.equal(index.search({ query: "half written line" }).length, 1);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("truncated/rewritten file triggers a clean rebuild", () => {
  const { index, sessionsDir, tmp } = setup();
  try {
    index.syncAll();
    const file = path.join(
      sessionsDir,
      "--Users-test-proj-compacted--",
      "2026-03-01T08-00-00_cmp333.jsonl",
    );
    // Rewrite the file shorter (simulating a replaced session file).
    const lines = readFixture("compacted.jsonl").trim().split("\n");
    fs.writeFileSync(file, lines.slice(0, 3).join("\n") + "\n");
    const summary = index.syncAll();
    assert.ok(summary.rebuilt.includes(file) || summary.synced.includes(file));
    const sessions = index.listSessions({});
    const comp = sessions.find((s) => s.id.startsWith("3333"));
    assert.equal(comp.turns, 2); // header + 2 messages
    // Stale rows gone.
    const q = index.query(
      "SELECT COUNT(*) AS n FROM turns WHERE session_id = '33333333-3333-4333-8333-333333333333'",
    );
    assert.equal(Number(q.rows[0].n), 2);
    assert.equal(index.search({ query: "\"deploying to staging\"" }).length, 0);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("deleted session file is dropped from index (rows + FTS)", () => {
  const { index, sessionsDir, tmp } = setup();
  try {
    index.syncAll();
    assert.ok(index.search({ query: "vendor-only" }).length >= 1);
    fs.rmSync(path.join(sessionsDir, "--Users-test-proj-branched--", "2026-02-10T14-00-00_brn222.jsonl"));
    const summary = index.syncAll();
    assert.equal(summary.removed.length, 1);
    assert.equal(index.listSessions({}).length, 2);
    assert.equal(index.search({ query: "vendor-only" }).length, 0);
    const orphan = index.query(
      "SELECT COUNT(*) AS n FROM turns WHERE session_id = '22222222-2222-4222-8222-222222222222'",
    );
    assert.equal(Number(orphan.rows[0].n), 0);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("sessions_read returns verbatim lines and errors on unknown session", () => {
  const { index, tmp } = setup();
  try {
    index.syncAll();
    const win = index.readWindow({
      sessionId: "11111111-1111-4111-8111-111111111111",
      fromSeq: 1,
      toSeq: 3,
    });
    assert.equal(win.lines.length, 3);
    const fixtureLines = readFixture("linear.jsonl").trim().split("\n");
    for (let i = 0; i < 3; i++) {
      // seq is the 0-based line number in the file; seq 0 is the header (not a turn).
      assert.equal(win.lines[i].verbatim, fixtureLines[i + 1]);
    }
    assert.throws(
      () => index.readWindow({ sessionId: "nope", fromSeq: 0, toSeq: 1 }),
      /unknown session id/,
    );
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("buildFtsQuery neutralizes FTS syntax", () => {
  assert.equal(buildFtsQuery("hello world"), '"hello" "world"');
  assert.equal(buildFtsQuery('"multi word"'), '"multi word"');
  assert.equal(buildFtsQuery('a"b'), '"a""b"');
  assert.equal(buildFtsQuery("  "), "");
  // Operator-looking input becomes literal phrases, not FTS operators.
  assert.equal(buildFtsQuery("a OR NOT b*"), '"a" "OR" "NOT" "b*"');
});

test("projectSlug derives the sessions-dir slug", () => {
  assert.equal(projectSlug("/x/--Users-y--/file.jsonl"), "--Users-y--");
});

test("FTS5 external-content deletion with multiple unindexed system rows keeps FTS integrity and accurate ftsTurnCount", async () => {
  const { DatabaseSync } = await import("node:sqlite");
  const tmp = mkTmpDir("plm-fts-del-");
  const sessionsDir = path.join(tmp, "sessions");
  const proj = path.join(sessionsDir, "--sys--");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  fs.mkdirSync(proj, { recursive: true });

  const f1 = path.join(proj, "2026-01-01T00-00-00_sys1.jsonl");
  const f2 = path.join(proj, "2026-01-01T00-01-00_sys2.jsonl");
  const writeSess = (file: string, id: string, needle: string) => {
    const lines = [
      JSON.stringify({ type: "session", version: 3, id, timestamp: "2026-01-01T00:00:00Z", cwd: "/tmp" }),
      JSON.stringify({ type: "message", id: `${id}-s1`, parentId: null, timestamp: "2026-01-01T00:00:01Z", message: { role: "system", content: "sys prompt 1" } }),
      JSON.stringify({ type: "message", id: `${id}-s2`, parentId: `${id}-s1`, timestamp: "2026-01-01T00:00:02Z", message: { role: "system", content: "sys prompt 2" } }),
      JSON.stringify({ type: "message", id: `${id}-u1`, parentId: `${id}-s2`, timestamp: "2026-01-01T00:00:03Z", message: { role: "user", content: `needle ${needle}` } }),
    ];
    fs.writeFileSync(file, lines.join("\n") + "\n");
  };

  writeSess(f1, "sys-1", "alpha_original_longer");
  writeSess(f2, "sys-2", "beta_stays");

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();
    const before = index.getStats();
    assert.equal(before.turnCount, 6);
    assert.equal(before.ftsTurnCount, 2, "ftsTurnCount must count only FTS-indexed turns");

    // Truncate/rewrite f1 shorter (hits resetFileStateInTx -> deleteSessionRowsInTx)
    writeSess(f1, "sys-1", "alpha_short");
    const rewriteSum = index.syncAll();
    assert.equal(rewriteSum.errors.length, 0);
    assert.equal(index.search({ query: "alpha_original_longer" }).length, 0);
    assert.equal(index.search({ query: "alpha_short" }).length, 1);

    // Delete f1 completely (previously threw SQLITE_CORRUPT_VTAB)
    fs.rmSync(f1);
    const delSum = index.syncAll();
    assert.equal(delSum.errors.length, 0);
    assert.equal(delSum.removed.length, 1);
    assert.equal(index.getStats().turnCount, 3);
    assert.equal(index.getStats().ftsTurnCount, 1);
    assert.equal(index.search({ query: "alpha_short" }).length, 0);
    assert.equal(index.search({ query: "beta_stays" }).length, 1);

    // Verify SQLite FTS5 internal integrity check passes
    const checkDb = new DatabaseSync(dbPath);
    try {
      checkDb.exec("INSERT INTO turns_fts(turns_fts) VALUES('integrity-check')");
    } finally {
      checkDb.close();
    }
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("makeSnippet centers on the matched term even when turn starts with [tool-result] or [thinking]", () => {
  const tmp = mkTmpDir("plm-snip-");
  const sessionsDir = path.join(tmp, "sessions");
  const proj = path.join(sessionsDir, "--snip--");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  fs.mkdirSync(proj, { recursive: true });

  const filler = "padding token alpha beta gamma ".repeat(150); // ~4,650 chars
  const file = path.join(proj, "2026-01-01T00-00-00_snip1.jsonl");
  const lines = [
    JSON.stringify({ type: "session", version: 3, id: "snip-1", timestamp: "2026-01-01T00:00:00Z", cwd: "/tmp" }),
    JSON.stringify({
      type: "message",
      id: "m1",
      parentId: null,
      timestamp: "2026-01-01T00:00:01Z",
      message: {
        role: "toolResult",
        toolName: "bash",
        content: [{ type: "text", text: `${filler}found deep_buried_needle_xyz in output ${"😀".repeat(20)}` }],
      },
    }),
  ];
  fs.writeFileSync(file, lines.join("\n") + "\n");

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();
    const hits = index.search({ query: "deep_buried_needle_xyz" });
    assert.equal(hits.length, 1);
    assert.match(hits[0].snippet, /\[deep_buried_needle_xyz\]/);
    // Must not start with [tool-result bash] (offset 0)
    assert.doesNotMatch(hits[0].snippet, /^\[tool-result bash\]/);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("healthy rebuild resets tables in place without unlinking the DB inode", async () => {
  const { DatabaseSync } = await import("node:sqlite");
  const { index, dbPath, tmp } = setup();
  try {
    index.syncAll();
    const inoBefore = fs.statSync(dbPath).ino;
    // Open a concurrent read-only handle simulating another Pi process
    const otherReader = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const summary = index.rebuild();
      assert.equal(summary.errors.length, 0);
      assert.equal(summary.rebuilt.length, 3);
      assert.equal(fs.statSync(dbPath).ino, inoBefore, "healthy rebuild must preserve DB inode");
      // Concurrent reader still sees fresh data on the same DB file
      const row = otherReader.prepare("SELECT COUNT(*) AS n FROM sessions").get() as { n: number };
      assert.equal(Number(row.n), 3);
    } finally {
      otherReader.close();
    }
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("partial trailing line stays unchanged on idle sync and inode replacement with larger file triggers rebuild", () => {
  const tmp = mkTmpDir("plm-ino-");
  const sessionsDir = path.join(tmp, "sessions");
  const proj = path.join(sessionsDir, "--ino--");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  fs.mkdirSync(proj, { recursive: true });

  const file = path.join(proj, "2026-01-01T00-00-00_ino1.jsonl");
  const header = JSON.stringify({ type: "session", version: 3, id: "ino-1", timestamp: "2026-01-01T00:00:00Z", cwd: "/tmp" });
  const m1 = JSON.stringify({ type: "message", id: "m1", parentId: null, timestamp: "2026-01-01T00:01:00Z", message: { role: "user", content: "original alpha token" } });
  fs.writeFileSync(file, `${header}\n${m1}\n{"truncated": true`);

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    const first = index.syncAll();
    assert.equal(first.rebuilt.length, 1);

    // Second sync with unchanged partial tail must hit the unchanged fast path
    const second = index.syncAll();
    assert.equal(second.skippedUnchanged, 1);
    assert.equal(second.synced.length, 0);

    // Atomic replacement (new inode) with a LARGER file must rebuild instead of appending mid-file
    const tmpReplacement = path.join(tmp, "replacement.jsonl");
    const m1New = JSON.stringify({ type: "message", id: "r1", parentId: null, timestamp: "2026-01-01T00:02:00Z", message: { role: "user", content: "replaced omega token with much longer content than before" } });
    const m2New = JSON.stringify({ type: "message", id: "r2", parentId: "r1", timestamp: "2026-01-01T00:03:00Z", message: { role: "assistant", content: "second replaced turn" } });
    fs.writeFileSync(tmpReplacement, `${header}\n${m1New}\n${m2New}\n`);
    fs.renameSync(tmpReplacement, file);

    const third = index.syncAll();
    assert.equal(third.errors.length, 0);
    assert.equal(third.rebuilt.length, 1);
    assert.equal(index.search({ query: "original" }).length, 0);
    assert.equal(index.search({ query: "omega" }).length, 1);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("readWindow activeBranchOnly skips large abandoned gaps and default fromSeq includes headerless seq 0", () => {
  const tmp = mkTmpDir("plm-rw-edge-");
  const sessionsDir = path.join(tmp, "sessions");
  const proj = path.join(sessionsDir, "--rw--");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  fs.mkdirSync(proj, { recursive: true });

  // Branched session with 60 abandoned turns between seq 1 and seq 62
  const branchedFile = path.join(proj, "2026-01-01T00-00-00_gap.jsonl");
  const lines = [
    JSON.stringify({ type: "session", version: 3, id: "gap-sess", timestamp: "2026-01-01T00:00:00Z", cwd: "/tmp" }),
    JSON.stringify({ type: "message", id: "root", parentId: null, timestamp: "2026-01-01T00:00:01Z", message: { role: "user", content: "root turn" } }),
  ];
  let prev = "root";
  for (let i = 1; i <= 60; i++) {
    const id = `ab-${i}`;
    lines.push(JSON.stringify({ type: "message", id, parentId: prev, timestamp: "2026-01-01T00:01:00Z", message: { role: "user", content: `abandoned ${i}` } }));
    prev = id;
  }
  lines.push(JSON.stringify({ type: "message", id: "act-2", parentId: "root", timestamp: "2026-01-01T00:02:00Z", message: { role: "user", content: "active after gap" } }));
  fs.writeFileSync(branchedFile, lines.join("\n") + "\n");

  // Headerless session where seq 0 is a real message turn
  const headerlessFile = path.join(proj, "2026-01-01T00-00-01_nohdr.jsonl");
  fs.writeFileSync(
    headerlessFile,
    JSON.stringify({ type: "message", id: "h0", parentId: null, timestamp: "2026-01-01T00:00:01Z", message: { role: "user", content: "seq zero turn" } }) + "\n",
  );

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();

    const activeWin = index.readWindow({ sessionId: "gap-sess", activeBranchOnly: true, maxLines: 10 });
    assert.deepEqual(
      activeWin.lines.map((l) => l.entryId),
      ["root", "act-2"],
    );
    assert.equal(activeWin.hasMoreBefore, false);
    assert.equal(activeWin.hasMoreAfter, false);

    const hdrlessWin = index.readWindow({ sessionId: "nohdr" });
    assert.equal(hdrlessWin.lines.length, 1);
    assert.equal(hdrlessWin.lines[0].seq, 0);
    assert.equal(hdrlessWin.hasMoreBefore, false);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("duplicate session IDs across files, monotonic updated_at, and NUL bytes in search queries are handled cleanly", () => {
  const tmp = mkTmpDir("plm-dup-");
  const sessionsDir = path.join(tmp, "sessions");
  const projA = path.join(sessionsDir, "--a--");
  const projB = path.join(sessionsDir, "--b--");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  fs.mkdirSync(projA, { recursive: true });
  fs.mkdirSync(projB, { recursive: true });

  const sharedHeader = JSON.stringify({ type: "session", version: 3, id: "dup-uuid", timestamp: "2026-01-01T00:00:00Z", cwd: "/tmp" });
  const fileA = path.join(projA, "2026-01-01T00-00-00_a.jsonl");
  const fileB = path.join(projB, "2026-01-01T00-00-00_b.jsonl");
  fs.writeFileSync(
    fileA,
    sharedHeader + "\n" + JSON.stringify({ type: "message", id: "m1", parentId: null, timestamp: "2026-01-05T12:00:00Z", message: { role: "user", content: "copy one unique_alpha" } }) + "\n",
  );
  fs.writeFileSync(
    fileB,
    sharedHeader + "\n" + JSON.stringify({ type: "message", id: "m1", parentId: null, timestamp: "2026-01-05T12:00:00Z", message: { role: "user", content: "copy two unique_beta" } }) + "\n",
  );

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    const sum = index.syncAll();
    assert.equal(sum.errors.length, 0);
    assert.equal(index.listSessions({}).length, 2);
    assert.equal(index.search({ query: "unique_alpha" }).length, 1);
    assert.equal(index.search({ query: "unique_beta" }).length, 1);

    // Appending an entry with an older timestamp must not move updated_at backwards
    fs.appendFileSync(
      fileA,
      JSON.stringify({ type: "message", id: "m2", parentId: "m1", timestamp: "2026-01-02T00:00:00Z", message: { role: "assistant", content: "older clock" } }) + "\n",
    );
    index.syncAll();
    const sessA = index.listSessions({}).find((s) => s.filePath === fileA)!;
    assert.equal(sessA.updatedAt, "2026-01-05T12:00:00Z");

    // NUL bytes inside quoted FTS query must not throw uncaught
    const nulRes = index.searchDetailed({ query: '"unique_alpha\u0000tail"' });
    assert.ok(Array.isArray(nulRes.hits));
  } finally {
    index.close();
    rmrf(tmp);
  }
});