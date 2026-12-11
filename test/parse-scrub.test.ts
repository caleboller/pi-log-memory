/**
 * parse-scrub.test.ts — unit tests for line parsing and secret scrubbing.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { parseLine, flattenContent, truncateContent, MAX_CONTENT_CHARS } from "../src/parse.ts";
import { scrubSecrets } from "../src/scrub.ts";

test("user message: string content extracted", () => {
  const p = parseLine(
    JSON.stringify({
      type: "message",
      id: "x1",
      parentId: null,
      timestamp: "2026-01-01T00:00:00.000Z",
      message: { role: "user", content: "hello world", timestamp: 1 },
    }),
  );
  assert.equal(p.ok, true);
  assert.equal(p.role, "user");
  assert.equal(p.content, "hello world");
  assert.equal(p.searchable, true);
});

test("system messages are indexed as thin rows, not content", () => {
  const p = parseLine(
    JSON.stringify({
      type: "message",
      id: "x2",
      parentId: null,
      timestamp: "2026-01-01T00:00:00.000Z",
      message: {
        role: "system",
        content: "",
        sections: { preamble: "You are an expert...".repeat(100), tools: "<tools>...</tools>" },
        timestamp: 1,
      },
    }),
  );
  assert.equal(p.ok, true);
  assert.equal(p.role, "system");
  assert.equal(p.content, "");
  assert.equal(p.searchable, false);
});

test("assistant: thinking tagged, tool calls digested, images marked not indexed", () => {
  const p = parseLine(
    JSON.stringify({
      type: "message",
      id: "x3",
      parentId: "x2",
      timestamp: "2026-01-01T00:00:01.000Z",
      message: {
        role: "assistant",
        content: [
          { type: "thinking", thinking: "pondering the parse", signature: "sig" },
          { type: "text", text: "the answer is 42" },
          { type: "image", data: "BASE64DATA".repeat(100), mimeType: "image/png" },
          { type: "toolCall", id: "c1", name: "bash", arguments: { command: "ls" } },
        ],
        timestamp: 1,
      },
    }),
  );
  assert.match(p.content, /\[thinking\] pondering the parse/);
  assert.match(p.content, /the answer is 42/);
  assert.match(p.content, /\(image: image\/png\)/);
  assert.match(p.content, /\[tool-call bash .*ls/);
  assert.doesNotMatch(p.content, /BASE64DATA/);
  assert.doesNotMatch(p.content, /sig/);
});

test("toolResult tagged with tool name", () => {
  const p = parseLine(
    JSON.stringify({
      type: "message",
      id: "x4",
      parentId: "x3",
      timestamp: "2026-01-01T00:00:02.000Z",
      message: {
        role: "toolResult",
        toolCallId: "c1",
        toolName: "bash",
        content: [{ type: "text", text: "file1\nfile2" }],
        isError: false,
        timestamp: 1,
      },
    }),
  );
  assert.equal(p.toolName, "bash");
  assert.match(p.content, /\[tool-result bash\]/);
  assert.match(p.content, /file1/);
});

test("malformed JSON does not throw", () => {
  const p = parseLine("{not json");
  assert.equal(p.ok, false);
  assert.match(p.error ?? "", /malformed JSON/);
});

test("non-entry JSON does not throw", () => {
  const p = parseLine(JSON.stringify({ foo: 1 }));
  assert.equal(p.ok, false);
});

test("compaction and branch_summary summaries are tagged and searchable", () => {
  const c = parseLine(
    JSON.stringify({
      type: "compaction",
      id: "x5",
      parentId: "x4",
      timestamp: "2026-01-01T00:00:03.000Z",
      summary: "User discussed the race condition.",
      firstKeptEntryId: "x5",
      tokensBefore: 100,
    }),
  );
  assert.match(c.content, /\[compaction-summary\]/);
  assert.match(c.content, /race condition/);
  assert.equal(c.searchable, true);

  const b = parseLine(
    JSON.stringify({
      type: "branch_summary",
      id: "x6",
      parentId: "x5",
      timestamp: "2026-01-01T00:00:04.000Z",
      fromId: "x4",
      summary: "Explored approach A.",
    }),
  );
  assert.match(b.content, /\[branch-summary\]/);
});

test("session_info yields a name update side effect", () => {
  const p = parseLine(
    JSON.stringify({
      type: "session_info",
      id: "x7",
      parentId: "x6",
      timestamp: "2026-01-01T00:00:05.000Z",
      name: "My Named Session",
    }),
  );
  assert.deepEqual(p.sessionUpdate, { name: "My Named Session" });
  assert.match(p.content, /My Named Session/);
});

test("header parsed with cwd/version/parent", () => {
  const p = parseLine(
    JSON.stringify({
      type: "session",
      version: 3,
      id: "uuid-1",
      timestamp: "2026-01-01T00:00:00.000Z",
      cwd: "/proj",
      parentSession: "/orig.jsonl",
    }),
  );
  assert.equal(p.ok, true);
  assert.equal(p.header?.id, "uuid-1");
  assert.equal(p.header?.cwd, "/proj");
  assert.equal(p.header?.parentSession, "/orig.jsonl");
});

test("oversized content is tail-truncated to the cap", () => {
  const big = "x".repeat(MAX_CONTENT_CHARS + 5000);
  const out = truncateContent(big);
  assert.equal(out.length, MAX_CONTENT_CHARS);
  assert.equal(truncateContent("small").length, 5);
});

test("flattenContent handles strings, blocks, and junk", () => {
  assert.equal(flattenContent("plain"), "plain");
  assert.equal(flattenContent([{ type: "text", text: "a" }, { type: "text", text: "b" }]), "a\nb");
  assert.equal(flattenContent(null), "");
  assert.equal(flattenContent([{ type: "unknown-block" }]), "");
});

// ---------- scrubbing ----------

test("scrub: AWS access key redacted", () => {
  const r = scrubSecrets("key AKIAIOSFODNN7EXAMPLE end");
  assert.doesNotMatch(r.text, /AKIAIOSFODNN7EXAMPLE/);
  assert.match(r.text, /\[redacted:aws-access-key\]/);
  assert.ok(r.redactions.includes("aws-access-key"));
});

test("scrub: sk- style API keys redacted", () => {
  const r = scrubSecrets("use sk-ant-api03-abcdefghijklmnop and sk-proj-XYZ12345678901234567890");
  assert.doesNotMatch(r.text, /sk-ant/);
  assert.doesNotMatch(r.text, /sk-proj/);
});

test("scrub: PEM private key block redacted wholesale", () => {
  const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEverybad\n-----END RSA PRIVATE KEY-----";
  const r = scrubSecrets(`before\n${pem}\nafter`);
  assert.doesNotMatch(r.text, /MIIEverybad/);
  assert.match(r.text, /before\n\[redacted:private-key\]\nafter/);
});

test("scrub: JWT redacted", () => {
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N";
  const r = scrubSecrets(`token ${jwt} done`);
  assert.doesNotMatch(r.text, /eyJhbGci/);
  assert.match(r.text, /\[redacted:jwt\]/);
});

test("scrub: URL credentials redacted, user kept", () => {
  const r = scrubSecrets("postgres://admin:s3cretpass@db.example.com:5432/mydb");
  assert.doesNotMatch(r.text, /s3cretpass/);
  assert.match(r.text, /postgres:\/\/admin:\[redacted:url-password\]@db\.example\.com/);
});

test("scrub: quoted secret assignment redacted", () => {
  const r = scrubSecrets('config: api_key = "sk-live-abcDEF1234567890"');
  assert.doesNotMatch(r.text, /sk-live-abcDEF1234567890/);
  assert.match(r.text, /api_key = "\[redacted:/);
});

test("scrub: innocuous text untouched (no false positives)", () => {
  const innocuous =
    "The token bucket algorithm; token: 5000 used. secret: the secret of the project is teamwork. " +
    "password is a common word here. replace(x, 'a', 'b') and REPLACE INTO are different things. " +
    "https://example.com/path?query=1";
  const r = scrubSecrets(innocuous);
  assert.equal(r.text, innocuous);
  assert.equal(r.redactions.length, 0);
});

test("scrub: github and slack tokens redacted", () => {
  const r = scrubSecrets("ghp_" + "a".repeat(36) + " and xoxb-123456789012-abcdefghij");
  assert.match(r.text, /\[redacted:github-token\]/);
  assert.match(r.text, /\[redacted:slack-token\]/);
});

test("metadata-only entries and empty toolResult/bashExecution are non-searchable (excluded from FTS)", () => {
  const usage = parseLine(
    JSON.stringify({
      type: "usage",
      id: "u1",
      parentId: null,
      timestamp: "2026-01-01T00:00:00Z",
      kind: "cache_warm",
      usage: { input: 10, output: 5, cacheRead: 1000 },
    }),
  );
  assert.equal(usage.ok, true);
  assert.equal(usage.searchable, false);

  const modelChange = parseLine(
    JSON.stringify({
      type: "model_change",
      id: "mc1",
      parentId: "u1",
      timestamp: "2026-01-01T00:00:01Z",
      provider: "openai",
      modelId: "gpt-test",
    }),
  );
  assert.equal(modelChange.ok, true);
  assert.equal(modelChange.searchable, false);

  const emptyTool = parseLine(
    JSON.stringify({
      type: "message",
      id: "tr1",
      parentId: "mc1",
      timestamp: "2026-01-01T00:00:02Z",
      message: { role: "toolResult", toolName: "bash", content: [] },
    }),
  );
  assert.equal(emptyTool.ok, true);
  assert.equal(emptyTool.searchable, false);
  assert.equal(emptyTool.content, "");
});