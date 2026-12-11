/**
 * session-fallback.test.ts — tests for the v2 upgrade:
 *  - Session-level fallback in sessions_search (zero/thin trigger, cross-turn
 *    multi-term BM25 rollup, coverage-weighted ranking, active_branch_only
 *    respect, config/env/per-call disable flag, zero degradation on rich hits)
 *  - Widened sessions_read default window (50 lines, optional from_seq/to_seq,
 *    totalTurns / hasMoreBefore / hasMoreAfter metadata)
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import {
  DEFAULT_READ_MAX_LINES,
  DEFAULT_SESSION_FALLBACK_MIN_HITS,
  LogIndex,
  buildSessionFallbackQuery,
  extractRelaxedTerms,
} from "../src/indexer.ts";
import { createToolHandlers, handleLogMemoryCommand } from "../src/tools.ts";
import { ALL_FIXTURES, buildSessionsRoot, mkTmpDir, rmrf } from "./helpers.mjs";

function setupFixtures(opts?: {
  sessionFallback?: boolean;
  sessionFallbackMinHits?: number;
  sessionFallbackLimit?: number;
}) {
  const tmp = mkTmpDir("plm-v2-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");
  buildSessionsRoot(sessionsDir, ALL_FIXTURES);
  const index = new LogIndex({ dbPath, sessionsDir, ...opts });
  index.syncAll();
  return { tmp, sessionsDir, dbPath, index };
}

function writeSession(
  sessionsDir: string,
  slug: string,
  filename: string,
  header: { id: string; timestamp: string; cwd: string },
  messages: Array<{ id: string; role: "user" | "assistant"; text: string; ts: string }>,
  sessionName?: string,
) {
  const dir = path.join(sessionsDir, slug);
  fs.mkdirSync(dir, { recursive: true });
  const lines: string[] = [
    JSON.stringify({ type: "session", version: 3, ...header }),
  ];
  let parentId: string | null = null;
  if (sessionName) {
    lines.push(
      JSON.stringify({
        type: "session_info",
        id: `${header.id.slice(0, 6)}00`,
        parentId: null,
        timestamp: header.timestamp,
        name: sessionName,
      }),
    );
    parentId = `${header.id.slice(0, 6)}00`;
  }
  for (const m of messages) {
    const content = m.role === "assistant" ? [{ type: "text", text: m.text }] : m.text;
    lines.push(
      JSON.stringify({
        type: "message",
        id: m.id,
        parentId,
        timestamp: m.ts,
        message: { role: m.role, content, timestamp: Date.parse(m.ts) },
      }),
    );
    parentId = m.id;
  }
  fs.writeFileSync(path.join(dir, filename), lines.join("\n") + "\n");
}

// ===========================================================================
// 1. Query relaxation helpers
// ===========================================================================

test("extractRelaxedTerms and buildSessionFallbackQuery strip stopwords, operators, possessives, and unsafe stars", () => {
  assert.deepEqual(
    extractRelaxedTerms('"Eternal Sunshine of the Spotless Mind"'),
    ["Eternal", "Sunshine", "Spotless", "Mind"],
  );
  assert.deepEqual(
    extractRelaxedTerms("John's financial status AND budget OR *wealthy*"),
    ["John", "financial", "status", "budget", "wealthy*"],
  );
  assert.deepEqual(extractRelaxedTerms("to be or not to be"), ["to", "be"]);
  assert.deepEqual(extractRelaxedTerms("*** ::: ()"), []);

  const built = buildSessionFallbackQuery('"Eternal Sunshine of the Spotless Mind"');
  assert.ok(built);
  assert.equal(built.query, '"Eternal" OR "Sunshine" OR "Spotless" OR "Mind"');
  assert.equal(buildSessionFallbackQuery("***"), null);
});

// ===========================================================================
// 2. Zero-hit cross-turn escalation
// ===========================================================================

test("session fallback: triggers on 0 turn hits when terms span different turns of the same session", () => {
  const { index, tmp } = setupFixtures();
  try {
    // In linear.jsonl: "Lisbon" is in seq 1/2/7, "zebrafish" in seq 3/4, "latte" in seq 6/7.
    // No single turn contains all three -> turn-level implicit AND returns 0 hits.
    const res = index.searchDetailed({ query: "Lisbon zebrafish latte" });
    assert.equal(res.hits.length, 0);
    assert.equal(res.usedFallback, false);
    assert.equal(res.usedSessionFallback, true);
    assert.equal(res.fallback, "session-level");
    assert.equal(res.sessionFallbackQuery, '"Lisbon" OR "zebrafish" OR "latte"');
    assert.ok(res.sessionCandidates && res.sessionCandidates.length >= 1);

    const top = res.sessionCandidates[0];
    assert.equal(top.sessionId, "11111111-1111-4111-8111-111111111111");
    assert.equal(top.name, "Lisbon trip planning");
    assert.equal(top.cwd, "/Users/test/proj-linear");
    assert.equal(top.startedAt, "2026-01-05T09:00:00.000Z");
    assert.equal(top.totalTurns, 8);
    assert.deepEqual(top.matchedTerms, ["Lisbon", "zebrafish", "latte"]);
    assert.ok(top.matchedTurns >= 4);
    assert.ok(top.seqRange[0] <= top.seqRange[1]);
    assert.ok(top.matchSummary.length > 0);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 3. Thin-hit trigger & threshold configurability
// ===========================================================================

test("session fallback: triggers on thin hits (< 3 default) and respects configurable minHits & limit", () => {
  const { index, tmp } = setupFixtures();
  try {
    assert.equal(index.isSessionFallbackEnabled(), true);
    assert.equal(index.getSessionFallbackMinHits(), DEFAULT_SESSION_FALLBACK_MIN_HITS);

    // "Manteigaria" matches exactly 1 turn (< default minHits=3) -> escalates AND preserves hit
    const thin = index.searchDetailed({ query: "Manteigaria" });
    assert.equal(thin.hits.length, 1);
    assert.equal(thin.usedSessionFallback, true);
    assert.equal(thin.fallback, "session-level");
    assert.ok(thin.sessionCandidates && thin.sessionCandidates.length === 1);
    assert.equal(thin.sessionCandidates[0].sessionId, "11111111-1111-4111-8111-111111111111");

    // With minHits=1, 1 hit is NOT thin -> no escalation
    const strictThreshold = index.searchDetailed({
      query: "Manteigaria",
      sessionFallbackMinHits: 1,
    });
    assert.equal(strictThreshold.hits.length, 1);
    assert.equal(strictThreshold.usedSessionFallback, false);
    assert.equal(strictThreshold.fallback, null);
    assert.equal(strictThreshold.sessionCandidates, undefined);

    // With limit=1 and 1 hit returned, does not spuriously escalate
    const cappedLimit = index.searchDetailed({ query: "Manteigaria", limit: 1 });
    assert.equal(cappedLimit.hits.length, 1);
    assert.equal(cappedLimit.usedSessionFallback, false);
    assert.equal(cappedLimit.sessionCandidates, undefined);

    // Single-session scoped search does not escalate cross-session
    const scoped = index.searchDetailed({
      query: "nonexistent_term_xyz",
      sessionId: "11111111-1111-4111-8111-111111111111",
    });
    assert.equal(scoped.hits.length, 0);
    assert.equal(scoped.usedSessionFallback, false);
    assert.equal(scoped.sessionCandidates, undefined);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 4. Session ranking correctness (coverage + BM25 rollup beats repetition spam)
// ===========================================================================

test("session fallback ranking: cross-turn multi-term coverage outranks single-term spam", () => {
  const tmp = mkTmpDir("plm-v2-rank-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");

  // Session A: mentions "Joanna" 12 times in filler turns, never mentions movie/memory
  writeSession(
    sessionsDir,
    "--locomo-conv-42--",
    "2022-05-01T10-00-00_aaaa0001.jsonl",
    { id: "aaaa0001-0000-4000-8000-000000000001", timestamp: "2022-05-01T10:00:00.000Z", cwd: "/locomo/conv-42" },
    Array.from({ length: 12 }, (_, i) => ({
      id: `a${String(i + 1).padStart(7, "0")}`,
      role: i % 2 === 0 ? "user" : "assistant",
      text: `Joanna: Hey Nate, nice weather today number ${i + 1}!`,
      ts: `2022-05-01T10:${String(i + 1).padStart(2, "0")}:00.000Z`,
    })),
    "conv-42 filler session",
  );

  // Session B: mentions "movie" once, no Joanna or memory
  writeSession(
    sessionsDir,
    "--locomo-conv-99--",
    "2022-05-02T10-00-00_bbbb0002.jsonl",
    { id: "bbbb0002-0000-4000-8000-000000000002", timestamp: "2022-05-02T10:00:00.000Z", cwd: "/locomo/conv-99" },
    [
      {
        id: "b0000001",
        role: "user",
        text: "Tim: Let's watch a movie tonight.",
        ts: "2022-05-02T10:01:00.000Z",
      },
    ],
    "conv-99 movie night",
  );

  // Session C: cross-turn gold session (q044 pattern!)
  // "Joanna" in turn 1, "watching movies" in turn 2, "romantic drama about memory" in turn 3
  writeSession(
    sessionsDir,
    "--locomo-conv-42--",
    "2022-01-21T19-31-00_cccc0003.jsonl",
    { id: "cccc0003-0000-4000-8000-000000000003", timestamp: "2022-01-21T19:31:00.000Z", cwd: "/locomo/conv-42" },
    [
      {
        id: "c0000001",
        role: "user",
        text: "Joanna: Hey Nate! Long time no see!",
        ts: "2022-01-21T19:32:00.000Z",
      },
      {
        id: "c0000002",
        role: "assistant",
        text: "Nate: Playing video games and watching movies are my main hobbies.",
        ts: "2022-01-21T19:36:00.000Z",
      },
      {
        id: "c0000003",
        role: "user",
        text: "Have you seen this romantic drama that is all about memory and relationships?",
        ts: "2022-01-21T19:39:00.000Z",
      },
      {
        id: "c0000004",
        role: "user",
        text: "Yep, that film is awesome. I first watched it around 3 years ago.",
        ts: "2022-01-21T19:40:00.000Z",
      },
    ],
    "conv-42 session_1 (Joanna & Nate)",
  );

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();

    // Query terms live across 3 different turns in Session C -> 0 turn hits -> session fallback
    const res = index.searchDetailed({ query: "Joanna movie memory" });
    assert.equal(res.hits.length, 0);
    assert.equal(res.fallback, "session-level");
    assert.ok(res.sessionCandidates && res.sessionCandidates.length === 3);

    // Session C MUST rank #1 because it covers all 3 terms (Porter stems movies->movie)
    assert.equal(res.sessionCandidates[0].sessionId, "cccc0003-0000-4000-8000-000000000003");
    assert.deepEqual(res.sessionCandidates[0].matchedTerms, ["Joanna", "movie", "memory"]);
    assert.ok(res.sessionCandidates[0].score > res.sessionCandidates[1].score);
    assert.ok(res.sessionCandidates[0].score > res.sessionCandidates[2].score);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 5. Active-branch filtering & punctuation + session-level combined fallback
// ===========================================================================

test("session fallback respects active_branch_only and composes with punctuation fallback", () => {
  const { index, tmp } = setupFixtures();
  try {
    // "route-based" only lives on the abandoned branch of branched.jsonl
    const abandonedOnly = index.searchDetailed({
      query: "route-based",
      activeBranchOnly: true,
    });
    assert.equal(abandonedOnly.hits.length, 0);
    assert.equal(abandonedOnly.usedFallback, true);
    assert.equal(abandonedOnly.usedSessionFallback, true);
    assert.equal(abandonedOnly.fallback, "session-level");
    assert.deepEqual(abandonedOnly.sessionCandidates, []);

    // Raw file path "test/auth_spec.rb" triggers punctuation fallback AND (< 3 hits) session fallback
    const pathRes = index.searchDetailed({ query: "test/auth_spec.rb" });
    assert.equal(pathRes.usedFallback, true);
    assert.equal(pathRes.usedSessionFallback, true);
    assert.equal(pathRes.fallback, "session-level");
    assert.ok(pathRes.hits.length >= 1);
    assert.ok(pathRes.sessionCandidates && pathRes.sessionCandidates.length >= 1);
    assert.equal(pathRes.sessionCandidates[0].sessionId, "33333333-3333-4333-8333-333333333333");
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 6. Disable via config, env var, and per-call parameter
// ===========================================================================

test("session fallback can be disabled via LogIndexOptions, per-call param, and env var", async () => {
  const { index: disabledIdx, tmp } = setupFixtures({ sessionFallback: false });
  try {
    assert.equal(disabledIdx.isSessionFallbackEnabled(), false);

    // Zero hits do NOT escalate when disabled at index level
    const res = disabledIdx.searchDetailed({ query: "Lisbon zebrafish latte" });
    assert.equal(res.hits.length, 0);
    assert.equal(res.usedSessionFallback, false);
    assert.equal(res.fallback, null);
    assert.equal(res.sessionCandidates, undefined);

    // /log-memory status reflects disabled flag
    const status = await handleLogMemoryCommand(disabledIdx, "status");
    assert.match(status.message, /sessionFallback=off/);

    // Tool handler returns no sessionCandidates when disabled
    const handlers = createToolHandlers(disabledIdx);
    const toolRes = await handlers.sessions_search({ query: "Lisbon zebrafish latte" });
    const parsed = JSON.parse(toolRes.content[0].text);
    assert.equal(parsed.count, 0);
    assert.equal(parsed.fallback, null);
    assert.equal("sessionCandidates" in parsed, false);

    // Per-call override can re-enable or disable explicitly
    const reenabled = await handlers.sessions_search({
      query: "Lisbon zebrafish latte",
      session_fallback: true,
    });
    const parsedRe = JSON.parse(reenabled.content[0].text);
    assert.equal(parsedRe.fallback, "session-level");
    assert.ok(parsedRe.sessionCandidates.length >= 1);
  } finally {
    disabledIdx.close();
    rmrf(tmp);
  }

  // Also test env var PI_LOG_MEMORY_SESSION_FALLBACK=0 through index.ts factory
  const envTmp = mkTmpDir("plm-v2-env-");
  const sessionsDir = path.join(envTmp, "sessions");
  const dbPath = path.join(envTmp, "data", "index.sqlite");
  buildSessionsRoot(sessionsDir, ALL_FIXTURES);

  const prevDb = process.env.PI_LOG_MEMORY_DB;
  const prevDir = process.env.PI_LOG_MEMORY_SESSIONS_DIR;
  const prevFb = process.env.PI_LOG_MEMORY_SESSION_FALLBACK;
  process.env.PI_LOG_MEMORY_DB = dbPath;
  process.env.PI_LOG_MEMORY_SESSIONS_DIR = sessionsDir;
  process.env.PI_LOG_MEMORY_SESSION_FALLBACK = "0";
  try {
    const { default: factory } = await import("../index.ts");
    const tools = new Map<string, { execute: (id: string, p: unknown) => Promise<{ content: Array<{ text: string }> }> }>();
    factory({
      registerTool(def: { name: string; execute: (id: string, p: unknown) => Promise<{ content: Array<{ text: string }> }> }) {
        tools.set(def.name, def);
      },
      on() {},
    } as never);

    const out = await tools.get("sessions_search")!.execute("t1", { query: "Lisbon zebrafish latte" });
    const json = JSON.parse(out.content[0].text);
    assert.equal(json.count, 0);
    assert.equal(json.fallback, null);
    assert.equal("sessionCandidates" in json, false);
  } finally {
    if (prevDb === undefined) delete process.env.PI_LOG_MEMORY_DB;
    else process.env.PI_LOG_MEMORY_DB = prevDb;
    if (prevDir === undefined) delete process.env.PI_LOG_MEMORY_SESSIONS_DIR;
    else process.env.PI_LOG_MEMORY_SESSIONS_DIR = prevDir;
    if (prevFb === undefined) delete process.env.PI_LOG_MEMORY_SESSION_FALLBACK;
    else process.env.PI_LOG_MEMORY_SESSION_FALLBACK = prevFb;
    rmrf(envTmp);
  }
});

// ===========================================================================
// 7. Normal rich-hit searches are NOT degraded by fallback path
// ===========================================================================

test("rich-hit searches (>= 3 hits) do not trigger session fallback and produce identical hits", async () => {
  const { index, tmp } = setupFixtures();
  try {
    // '"Blue Bottle" OR zebrafish' matches 3 turns across linear.jsonl
    const withFb = index.searchDetailed({ query: '"Blue Bottle" OR zebrafish', sessionFallback: true });
    const withoutFb = index.searchDetailed({ query: '"Blue Bottle" OR zebrafish', sessionFallback: false });

    assert.ok(withFb.hits.length >= 3);
    assert.equal(withFb.usedSessionFallback, false);
    assert.equal(withFb.fallback, null);
    assert.equal(withFb.sessionCandidates, undefined);
    assert.equal(withFb.sessionFallbackQuery, undefined);
    assert.deepEqual(withFb.hits, withoutFb.hits);

    // Tool output omits sessionCandidates on rich hits (zero token bloat)
    const handlers = createToolHandlers(index);
    const res = await handlers.sessions_search({ query: '"Blue Bottle" OR zebrafish' });
    const json = JSON.parse(res.content[0].text);
    assert.equal(json.fallback, null);
    assert.equal("sessionCandidates" in json, false);
    assert.equal("sessionFallbackQuery" in json, false);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

// ===========================================================================
// 8. Widened sessions_read window (default 50, optional from_seq/to_seq)
// ===========================================================================

test("sessions_read: default window widened to 50 turns with optional from_seq/to_seq and pagination flags", async () => {
  assert.equal(DEFAULT_READ_MAX_LINES, 50);

  const tmp = mkTmpDir("plm-v2-read-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");

  // 35-turn session (previously clipped at 20; now fits in one default read!)
  writeSession(
    sessionsDir,
    "--test-medium--",
    "2026-04-01T10-00-00_med0001.jsonl",
    { id: "dddd0001-0000-4000-8000-000000000001", timestamp: "2026-04-01T10:00:00.000Z", cwd: "/test/med" },
    Array.from({ length: 35 }, (_, i) => ({
      id: `m${String(i + 1).padStart(7, "0")}`,
      role: i % 2 === 0 ? "user" : "assistant",
      text: `Medium turn ${i + 1}`,
      ts: `2026-04-01T10:${String(i).padStart(2, "0")}:00.000Z`,
    })),
  );

  // 65-turn session (tests pagination flags beyond default 50)
  writeSession(
    sessionsDir,
    "--test-long--",
    "2026-04-02T10-00-00_lng0002.jsonl",
    { id: "eeee0002-0000-4000-8000-000000000002", timestamp: "2026-04-02T10:00:00.000Z", cwd: "/test/long" },
    Array.from({ length: 65 }, (_, i) => ({
      id: `l${String(i + 1).padStart(7, "0")}`,
      role: i % 2 === 0 ? "user" : "assistant",
      text: `Long turn ${i + 1}`,
      ts: `2026-04-02T10:${String(Math.floor(i / 2)).padStart(2, "0")}:${String((i % 2) * 30).padStart(2, "0")}.000Z`,
    })),
  );

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();
    const handlers = createToolHandlers(index);

    // Omitting from_seq/to_seq reads all 35 turns in one call
    const medAll = JSON.parse(
      (await handlers.sessions_read({ session_id: "dddd0001-0000-4000-8000-000000000001" })).content[0].text,
    );
    assert.equal(medAll.lines.length, 35);
    assert.equal(medAll.totalTurns, 35);
    assert.equal(medAll.hasMoreBefore, false);
    assert.equal(medAll.hasMoreAfter, false);

    // Explicit narrow window is strictly honored with accurate hasMoreBefore/After
    const medSlice = JSON.parse(
      (
        await handlers.sessions_read({
          session_id: "dddd0001-0000-4000-8000-000000000001",
          from_seq: 10,
          to_seq: 15,
        })
      ).content[0].text,
    );
    assert.equal(medSlice.lines.length, 6);
    assert.equal(medSlice.totalTurns, 35);
    assert.equal(medSlice.hasMoreBefore, true);
    assert.equal(medSlice.hasMoreAfter, true);

    // Long 65-turn session: default reads 50 with hasMoreAfter=true, page 2 reads remaining 15
    const longP1 = index.readWindow({ sessionId: "eeee0002-0000-4000-8000-000000000002" });
    assert.equal(longP1.lines.length, 50);
    assert.equal(longP1.totalTurns, 65);
    assert.equal(longP1.hasMoreBefore, false);
    assert.equal(longP1.hasMoreAfter, true);

    const longP2 = index.readWindow({
      sessionId: "eeee0002-0000-4000-8000-000000000002",
      fromSeq: 51,
      toSeq: 65,
    });
    assert.equal(longP2.lines.length, 15);
    assert.equal(longP2.hasMoreBefore, true);
    assert.equal(longP2.hasMoreAfter, false);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("session fallback: per-term budget prevents 300-turn single-term spam from starving multi-term gold session", () => {
  const tmp = mkTmpDir("plm-v2-starve-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");

  // 300 short turns spamming "quartz" across a noisy session (> old global LIMIT 250)
  writeSession(
    sessionsDir,
    "--spam--",
    "2026-01-01T00-00-00_spam0001.jsonl",
    { id: "spam0001-0000-4000-8000-000000000001", timestamp: "2026-01-01T00:00:00Z", cwd: "/spam" },
    Array.from({ length: 300 }, (_, i) => ({
      id: `sp${String(i + 1).padStart(6, "0")}`,
      role: i % 2 === 0 ? "user" : "assistant",
      text: `quartz quartz quartz #${i + 1}`,
      ts: `2026-01-01T00:00:${String(i % 60).padStart(2, "0")}Z`,
    })),
    "quartz spam session",
  );

  // Gold session spans "quartz", "chronometer", and "horology" across 3 turns
  writeSession(
    sessionsDir,
    "--gold--",
    "2026-01-02T00-00-00_gold0002.jsonl",
    { id: "gold0002-0000-4000-8000-000000000002", timestamp: "2026-01-02T00:00:00Z", cwd: "/gold" },
    [
      {
        id: "g0000001",
        role: "user",
        text: "We briefly compared quartz oscillators with mechanical movements in this long discussion of engineering tradeoffs.",
        ts: "2026-01-02T00:01:00Z",
      },
      {
        id: "g0000002",
        role: "assistant",
        text: "A marine chronometer requires temperature compensation.",
        ts: "2026-01-02T00:02:00Z",
      },
      {
        id: "g0000003",
        role: "user",
        text: "That is classic horology.",
        ts: "2026-01-02T00:03:00Z",
      },
    ],
    "horology gold session",
  );

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();
    const res = index.searchDetailed({ query: "quartz chronometer horology" });
    assert.equal(res.hits.length, 0);
    assert.equal(res.fallback, "session-level");
    assert.ok(res.sessionCandidates && res.sessionCandidates.length >= 2);
    assert.equal(res.sessionCandidates[0].sessionId, "gold0002-0000-4000-8000-000000000002");
    assert.deepEqual(res.sessionCandidates[0].matchedTerms, ["quartz", "chronometer", "horology"]);
  } finally {
    index.close();
    rmrf(tmp);
  }
});

test("session fallback: additive per-turn BM25 ranks co-occurring multi-term turns above scattered single-term hits", () => {
  const tmp = mkTmpDir("plm-v2-cooccur-");
  const sessionsDir = path.join(tmp, "sessions");
  const dbPath = path.join(tmp, "data", "index.sqlite");

  // Session A: "cobalt" and "turbine" co-occur in the same turn, "ceramic" in turn 2
  writeSession(
    sessionsDir,
    "--cooccur--",
    "2026-01-01T00-00-00_co0001.jsonl",
    { id: "co0001-0000-4000-8000-000000000001", timestamp: "2026-01-01T00:00:00Z", cwd: "/co" },
    [
      {
        id: "co000001",
        role: "user",
        text: "We tested the cobalt turbine blade alloy under load.",
        ts: "2026-01-01T00:01:00Z",
      },
      {
        id: "co000002",
        role: "assistant",
        text: "Adding a ceramic thermal coating improved endurance.",
        ts: "2026-01-01T00:02:00Z",
      },
    ],
    "co-occurring session",
  );

  // Session B: all 3 terms present, but scattered across 3 separate turns
  writeSession(
    sessionsDir,
    "--scatter--",
    "2026-01-02T00-00-00_sc0002.jsonl",
    { id: "sc0002-0000-4000-8000-000000000002", timestamp: "2026-01-02T00:00:00Z", cwd: "/sc" },
    [
      {
        id: "sc000001",
        role: "user",
        text: "We ordered cobalt paint for the studio wall.",
        ts: "2026-01-02T00:01:00Z",
      },
      {
        id: "sc000002",
        role: "assistant",
        text: "The wind turbine outside the office was spinning fast.",
        ts: "2026-01-02T00:02:00Z",
      },
      {
        id: "sc000003",
        role: "user",
        text: "I bought a ceramic coffee mug on the way home.",
        ts: "2026-01-02T00:03:00Z",
      },
    ],
    "scattered session",
  );

  const index = new LogIndex({ dbPath, sessionsDir });
  try {
    index.syncAll();
    const res = index.searchDetailed({ query: "cobalt turbine ceramic" });
    assert.equal(res.hits.length, 0);
    assert.equal(res.fallback, "session-level");
    assert.equal(res.sessionCandidates?.length, 2);
    // Co-occurring session must outrank scattered session under additive per-turn BM25
    assert.equal(res.sessionCandidates![0].sessionId, "co0001-0000-4000-8000-000000000001");
    assert.ok(res.sessionCandidates![0].score > res.sessionCandidates![1].score);
  } finally {
    index.close();
    rmrf(tmp);
  }
});
