/**
 * tools.test.ts — smoke test of the pi-facing wiring:
 * the extension factory registers exactly the four tools with a mock
 * ExtensionAPI, and each tool executes end-to-end against fixture sessions.
 *
 * Requires node_modules/typebox (symlink to pi's bundled typebox; see README).
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as path from "node:path";
import { buildSessionsRoot, mkTmpDir, rmrf, ALL_FIXTURES } from "./helpers.mjs";

const tmp = mkTmpDir("plm-tools-");
const sessionsDir = path.join(tmp, "sessions");
const dbPath = path.join(tmp, "tools.sqlite");
buildSessionsRoot(sessionsDir, ALL_FIXTURES);
process.env.PI_LOG_MEMORY_DB = dbPath;
process.env.PI_LOG_MEMORY_SESSIONS_DIR = sessionsDir;

const { default: factory } = await import("../index.ts");

interface MockTool {
  name: string;
  description: string;
  parameters: unknown;
  execute(toolCallId: string, params: unknown): Promise<{
    content: Array<{ type: string; text: string }>;
    details?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

function makeMockPi() {
  const tools = new Map<string, MockTool>();
  const handlers = new Map<string, (event: unknown) => void | Promise<void>>();
  return {
    tools,
    handlers,
    registerTool(def: MockTool) {
      tools.set(def.name, def);
    },
    on(event: string, handler: (event: unknown) => void | Promise<void>) {
      handlers.set(event, handler);
    },
  };
}

function parseJson(result: { content: Array<{ type: string; text: string }> }) {
  return JSON.parse(result.content[0].text);
}

test("factory registers exactly the four required tools", async () => {
  const pi = makeMockPi();
  factory(pi as never);
  assert.deepEqual(
    [...pi.tools.keys()].sort(),
    ["sessions_list", "sessions_query", "sessions_read", "sessions_search"],
  );
  for (const tool of pi.tools.values()) {
    assert.ok(tool.description.length > 20, `${tool.name} has a description`);
    assert.ok(tool.parameters, `${tool.name} has a parameter schema`);
  }
  assert.ok(pi.handlers.has("session_start"));
  assert.ok(pi.handlers.has("session_shutdown"));
});

test("session_start kicks off a background sync that completes", async () => {
  const pi = makeMockPi();
  factory(pi as never);
  const start = pi.handlers.get("session_start");
  assert.ok(start);
  await start!({ reason: "startup" });
  // Poll until the background scan lands (bounded, no fixed sleeps).
  const deadline = Date.now() + 10_000;
  let count = 0;
  while (Date.now() < deadline) {
    const res = await pi.tools.get("sessions_list")!.execute("t1", { limit: 10 });
    count = parseJson(res).count;
    if (count === 3) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.equal(count, 3);
});

test("sessions_list tool returns fixture sessions and supports cwd and date-range filters", async () => {
  const pi = makeMockPi();
  factory(pi as never);
  const res = await pi.tools.get("sessions_list")!.execute("t1", { limit: 10 });
  const data = parseJson(res);
  assert.equal(data.count, 3);
  const ids = data.sessions.map((s: { id: string }) => s.id);
  assert.ok(ids.includes("11111111-1111-4111-8111-111111111111"));

  const byCwd = parseJson(
    await pi.tools.get("sessions_list")!.execute("t2", { cwd: "proj-branched" }),
  );
  assert.equal(byCwd.count, 1);
  assert.equal(byCwd.sessions[0].id, "22222222-2222-4222-8222-222222222222");

  // LIKE wildcards in cwd are escaped
  const wildCwd = parseJson(
    await pi.tools.get("sessions_list")!.execute("t3", { cwd: "%" }),
  );
  assert.equal(wildCwd.count, 0);

  // Date range (since + until) isolates February's branched session
  const byRange = parseJson(
    await pi.tools.get("sessions_list")!.execute("t4", {
      since: "2026-02-01T00:00:00.000Z",
      until: "2026-02-28T23:59:59.999Z",
    }),
  );
  assert.equal(byRange.count, 1);
  assert.equal(byRange.sessions[0].id, "22222222-2222-4222-8222-222222222222");
});

test("sessions_search tool returns ranked hits with snippets", async () => {
  const pi = makeMockPi();
  factory(pi as never);
  const res = await pi.tools.get("sessions_search")!.execute("t1", { query: "zebrafish" });
  const data = parseJson(res);
  // "zebrafish" appears in the user message and in the assistant's thinking block.
  assert.ok(data.count >= 2);
  assert.match(data.hits[0].snippet, /\[zebrafish\]/);
  assert.ok(data.hits.every((h: { sessionId: string }) => h.sessionId === "11111111-1111-4111-8111-111111111111"));
});

test("sessions_read tool returns verbatim turns", async () => {
  const pi = makeMockPi();
  factory(pi as never);
  const res = await pi.tools.get("sessions_read")!.execute("t1", {
    session_id: "11111111-1111-4111-8111-111111111111",
    from_seq: 1,
    to_seq: 2,
  });
  const data = parseJson(res);
  assert.equal(data.lines.length, 2);
  assert.match(data.lines[0].verbatim, /"role":"user"/);
  // verbatim includes the unscrubbed key on seq 3 (line 3 = l0000003)
  const res2 = await pi.tools.get("sessions_read")!.execute("t1", {
    session_id: "11111111-1111-4111-8111-111111111111",
    from_seq: 3,
    to_seq: 3,
  });
  assert.match(parseJson(res2).lines[0].verbatim, /AKIAIOSFODNN7EXAMPLE/);
});

test("sessions_query tool runs SQL and rejects writes", async () => {
  const pi = makeMockPi();
  factory(pi as never);
  const ok = await pi.tools.get("sessions_query")!.execute("t1", {
    sql: "SELECT COUNT(*) AS n FROM sessions",
  });
  assert.equal(parseJson(ok).rows[0].n, 3);

  const bad = await pi.tools.get("sessions_query")!.execute("t1", {
    sql: "DELETE FROM sessions",
  });
  assert.equal(bad.isError, true);
  assert.match(bad.content[0].text, /only SELECT/);
});

test("session_shutdown keeps index closed until a subsequent session_start", async () => {
  const pi = makeMockPi();
  factory(pi as never);
  const start = pi.handlers.get("session_start")!;
  const shutdown = pi.handlers.get("session_shutdown")!;

  await start({ reason: "startup" });
  await shutdown({ reason: "quit" });

  // While shut down, tool calls report the index is closed rather than reopening silently.
  const closedRes = await pi.tools.get("sessions_list")!.execute("t1", { limit: 10 });
  assert.equal(closedRes.isError, true);
  assert.match(closedRes.content[0].text, /LogIndex is closed/);

  // A subsequent session_start reopens cleanly.
  await start({ reason: "reload" });
  const reopenedRes = await pi.tools.get("sessions_list")!.execute("t2", { limit: 10 });
  assert.equal(Boolean(reopenedRes.isError), false);
  assert.equal(parseJson(reopenedRes).count, 3);
});

test.after(() => {
  rmrf(tmp);
});