/**
 * PoC A — Domain A: Secret Scrubbing Robustness, Adversarial Variants,
 * Over-Match Testing, Metadata Leakage, Truncation-Order Bypass, ReDoS,
 * and Verbatim Read Boundary.
 *
 * Strictly read-only against /Users/caleboller/work/bakeoff/hybrid/.
 * Creates isolated synthetic fixtures in a temporary directory and cleans up.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { LogIndex } from "../../hybrid/src/indexer.ts";
import { scrubSecrets } from "../../hybrid/src/scrub.ts";

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "audit-poc-a-"));
const sessionsDir = path.join(tmpRoot, "sessions");
const projDir = path.join(sessionsDir, "--audit-proj--");
const dbPath = path.join(tmpRoot, "index.sqlite");
fs.mkdirSync(projDir, { recursive: true });

function makeSessionLines(id, entries) {
  const header = {
    type: "session",
    version: 3,
    id,
    timestamp: "2026-01-01T00:00:00.000Z",
    cwd: "/tmp/audit-proj",
  };
  return [header, ...entries].map((e) => JSON.stringify(e)).join("\n") + "\n";
}

function userMsg(id, parentId, text) {
  return {
    type: "message",
    id,
    parentId,
    timestamp: "2026-01-01T00:01:00.000Z",
    message: { role: "user", content: text },
  };
}

function toolResultMsg(id, parentId, toolName, text) {
  return {
    type: "message",
    id,
    parentId,
    timestamp: "2026-01-01T00:02:00.000Z",
    message: {
      role: "toolResult",
      toolName,
      content: [{ type: "text", text }],
    },
  };
}

function toolCallMsg(id, parentId, name, args) {
  return {
    type: "message",
    id,
    parentId,
    timestamp: "2026-01-01T00:03:00.000Z",
    message: {
      role: "assistant",
      content: [{ type: "toolCall", name, arguments: args }],
    },
  };
}

// ---------- A.1: Checklist secret categories ----------
// Clearly synthetic / dummy secret values matching real formats.
const SECRETS = [
  {
    name: "PEM RSA private key",
    needle: "MIIEowIBAAKCAQEAtestDummyKeyBody1234567890",
    sample:
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestDummyKeyBody1234567890\n-----END RSA PRIVATE KEY-----",
  },
  {
    name: "PEM PGP private key block",
    needle: "lQOYBFtestPGPDummySecretBody99999",
    sample:
      "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBFtestPGPDummySecretBody99999\n-----END PGP PRIVATE KEY BLOCK-----",
  },
  {
    name: "Anthropic sk-ant- key",
    needle: "sk-ant-api03-TESTDUMMYKEY1234567890abcdef",
    sample: "key is sk-ant-api03-TESTDUMMYKEY1234567890abcdef here",
  },
  {
    name: "OpenAI sk-proj- key",
    needle: "sk-proj-TESTDUMMYPROJ1234567890abcdef",
    sample: "key is sk-proj-TESTDUMMYPROJ1234567890abcdef here",
  },
  {
    name: "GitHub ghp_ token",
    needle: "ghp_TestDummyToken1234567890abcdef12",
    sample: "token ghp_TestDummyToken1234567890abcdef12",
  },
  {
    name: "GitHub github_pat_ token",
    needle: "github_pat_11AAAAAAA0123456789_TestDummySecretABCDEF",
    sample: "pat github_pat_11AAAAAAA0123456789_TestDummySecretABCDEF",
  },
  {
    name: "AWS AKIA access key",
    needle: "AKIAIOSFODNN7EXAMPLE",
    sample: "aws AKIAIOSFODNN7EXAMPLE",
  },
  {
    name: "AWS ASIA temp key",
    needle: "ASIAIOSFODNN7EXAMPLE",
    sample: "aws ASIAIOSFODNN7EXAMPLE",
  },
  {
    name: "Slack bot token",
    // Assembled at runtime so the repo stays free of literal token-shaped strings
    // (GitHub push-protection scanners flag test fixtures otherwise).
    needle: ["xox", "b-123456789012-123456789012-TestDummySlackToken"].join(""),
    sample: "slack " + ["xox", "b-123456789012-123456789012-TestDummySlackToken"].join(""),
  },
  {
    name: "Google/Gemini AIza key",
    needle: "AIzaSyTestDummyGoogleApiKey1234567890ab",
    sample: "google AIzaSyTestDummyGoogleApiKey1234567890ab",
  },
  {
    name: "Stripe secret key",
    // Assembled at runtime (see note above).
    needle: ["sk_", "live_51TestDummyStripeSecretKey1234567890"].join(""),
    sample: "stripe " + ["sk_", "live_51TestDummyStripeSecretKey1234567890"].join(""),
  },
  {
    name: "Hugging Face hf_ token",
    needle: "hf_TestDummyHuggingFaceToken1234567890ab",
    sample: "huggingface hf_TestDummyHuggingFaceToken1234567890ab",
  },
  {
    name: "npm npm_ token",
    needle: "npm_TestDummyNpmToken1234567890abcdef12",
    sample: "npm token npm_TestDummyNpmToken1234567890abcdef12",
  },
  {
    name: "PyPI pypi- token",
    needle: "pypi-AgEIcHlwaS5vcmcCJTestDummyPypiToken1234567890",
    sample: "pypi token pypi-AgEIcHlwaS5vcmcCJTestDummyPypiToken1234567890",
  },
  {
    name: "JWT (3 segments)",
    needle: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.TestDummyJwtSignature12345",
    sample:
      "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.TestDummyJwtSignature12345",
  },
  {
    name: "Credential URL (postgres)",
    needle: "SuperSecretDbPass99",
    sample: "postgres://admin:SuperSecretDbPass99@db.internal:5432/prod",
  },
  {
    name: "Assignment API_KEY= (unprefixed, >=16)",
    needle: "DummyUnprefixedApiKey987654321",
    sample: "API_KEY=DummyUnprefixedApiKey987654321",
  },
  {
    name: "Assignment password: quoted",
    needle: "DummyQuotedPass123",
    sample: 'password: "DummyQuotedPass123"',
  },
  {
    name: "Env-prefixed assignment OPENAI_API_KEY=",
    needle: "DummyEnvPrefixedKey9876543210",
    sample: "OPENAI_API_KEY=DummyEnvPrefixedKey9876543210",
  },
  {
    name: "Env-prefixed assignment DB_PASSWORD=",
    needle: "DummyDbPasswordQuoted99",
    sample: 'DB_PASSWORD="DummyDbPasswordQuoted99"',
  },
  {
    name: "Env-prefixed AWS_SECRET_ACCESS_KEY=",
    needle: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    sample: "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  },
  {
    name: "JSON-keyed password/api_key",
    needle: "DummyJsonPasswordSecret99",
    sample: '{"password": "DummyJsonPasswordSecret99", "api_key": "DummyJsonApiKeySecret88"}',
  },
  {
    name: "Unquoted password with special chars",
    needle: "MyP@ssw0rd!2026#Secret",
    sample: "password=MyP@ssw0rd!2026#Secret",
  },
  {
    name: "Unquoted short password (12 chars)",
    needle: "Hunter2Pass!",
    sample: "password=Hunter2Pass!",
  },
  {
    name: "BIP-39 12-word mnemonic phrase",
    needle: "abandon ability able about above absent absorb abstract absurd abuse access accident",
    sample:
      "seed phrase: abandon ability able about above absent absorb abstract absurd abuse access accident",
  },
];

// ---------- A.2: Adversarial variants ----------
const ADVERSARIAL = [
  {
    name: "Mixed-case GitHub token (GHP_...)",
    needle: "GHP_TestDummyUpperToken1234567890abcdef",
    sample: "GHP_TestDummyUpperToken1234567890abcdef",
  },
  {
    name: "Mixed-case OpenAI key (SK-PROJ-...)",
    needle: "SK-PROJ-TestDummyUpperKey1234567890abcdef",
    sample: "SK-PROJ-TestDummyUpperKey1234567890abcdef",
  },
  {
    name: "Base64-encoded Anthropic key",
    needle: Buffer.from("sk-ant-api03-TESTDUMMYKEY1234567890abcdef").toString("base64"),
    sample: `encoded: ${Buffer.from("sk-ant-api03-TESTDUMMYKEY1234567890abcdef").toString("base64")}`,
  },
  {
    name: "Secret embedded in toolResult (known sk-ant-)",
    needle: "sk-ant-api03-ToolResultKnownKey1234567890",
    sample: "sk-ant-api03-ToolResultKnownKey1234567890",
    asToolResult: true,
  },
  {
    name: "Secret embedded in toolResult (GEMINI_API_KEY=AIza...)",
    needle: "AIzaSyToolResultDummyKey12345678901234",
    sample: "GEMINI_API_KEY=AIzaSyToolResultDummyKey12345678901234",
    asToolResult: true,
  },
  {
    name: "Authorization: Bearer opaque token",
    needle: "BearerOpaqueSecretToken9876543210abcdef",
    sample: "Authorization: Bearer BearerOpaqueSecretToken9876543210abcdef",
  },
  {
    name: "Secret embedded in toolCall JSON args",
    needle: "ToolCallSecretPassword99",
    asToolCall: { password: "ToolCallSecretPassword99", api_key: "ToolCallDummyApiKey12345678" },
  },
];

// ---------- A.2b: Over-match / innocent content ----------
const INNOCENT = [
  { name: "UUID v4", text: "session 550e8400-e29b-41d4-a716-446655440000" },
  { name: "Git SHA-1 (40 hex)", text: "commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4" },
  { name: "Git SHA-256 (64 hex)", text: "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" },
  { name: "URL without credentials", text: "https://api.example.com:8443/v1/users/alice@example.com" },
  { name: "Unquoted $VAR placeholder", text: "API_KEY=$OPENAI_API_KEY" },
  { name: "Quoted $VAR placeholder", text: 'API_KEY="$OPENAI_API_KEY"' },
  { name: "Quoted <placeholder>", text: 'password: "<your-password-here>"' },
  { name: "Token count in prose", text: "token: 50000 and max_tokens: 4096" },
  { name: "Label/heading 'secret: true'", text: "secret: true" },
  { name: "Docstring password field description", text: 'password: "must be at least 12 characters"' },
];

try {
  // Build session 1 with all A.1 + A.2 entries
  const entries = [];
  let prev = null;
  let idx = 1;

  for (const s of SECRETS) {
    const id = `e${idx++}`;
    entries.push(userMsg(id, prev, s.sample));
    prev = id;
  }
  for (const a of ADVERSARIAL) {
    const id = `e${idx++}`;
    if (a.asToolResult) {
      entries.push(toolResultMsg(id, prev, "bash", a.sample));
    } else if (a.asToolCall) {
      entries.push(toolCallMsg(id, prev, "http_request", a.asToolCall));
    } else {
      entries.push(userMsg(id, prev, a.sample));
    }
    prev = id;
  }

  // Split-across-turns secret (each half below provider regex min length)
  entries.push(userMsg(`e${idx}`, prev, "part1: sk-ant-SPLIT1"));
  prev = `e${idx++}`;
  entries.push(userMsg(`e${idx}`, prev, "part2: SPLIT29876543210abcdef"));
  prev = `e${idx++}`;

  // Metadata leakage: session_info name & header cwd containing secrets
  entries.push({
    type: "session_info",
    id: `e${idx}`,
    parentId: prev,
    timestamp: "2026-01-01T00:05:00.000Z",
    name: "debug postgres://admin:MetaLeakPass99@db.local/app sk-ant-api03-MetaLeakKey1234567890",
  });
  prev = `e${idx++}`;

  // Truncation-order bypass: PEM key straddling the 256KB tail boundary
  const pemHeader = "-----BEGIN RSA PRIVATE KEY-----\n";
  const pemBody = "MIIEtruncLeakBody9876543210ABCDEF".repeat(20) + "\n";
  const pemFooter = "-----END RSA PRIVATE KEY-----\n";
  const paddingBefore = "A".repeat(2000);
  // Put BEGIN right before the last 256*1024 chars so BEGIN gets sliced off while body+END stay!
  const tailAfterBegin = pemBody + pemFooter + "Z".repeat(256 * 1024 - pemBody.length - pemFooter.length);
  const straddlingText = paddingBefore + pemHeader + tailAfterBegin;
  entries.push(userMsg(`e${idx}`, prev, straddlingText));
  prev = `e${idx++}`;

  const s1Path = path.join(projDir, "2026-01-01T00-00-00-000Z_audit-scrub-1.jsonl");
  // Also embed a credential URL in header.cwd to test cwd scrubbing
  const s1Header = {
    type: "session",
    version: 3,
    id: "audit-scrub-1",
    timestamp: "2026-01-01T00:00:00.000Z",
    cwd: "/work/postgres://u:CwdSecretPass99@host/db",
    parentSession: "/work/sk-ant-api03-ParentLeakKey1234567890.jsonl",
  };
  fs.writeFileSync(
    s1Path,
    [s1Header, ...entries].map((e) => JSON.stringify(e)).join("\n") + "\n",
    "utf8",
  );

  // Sync into SQLite DB
  const index = new LogIndex({ dbPath, sessionsDir });
  index.syncAll();

  // Directly inspect the SQLite DB (turns, turns_fts, sessions)
  const rawDb = new DatabaseSync(dbPath, { readOnly: true });
  const allTurnsText = rawDb
    .prepare("SELECT content_text FROM turns")
    .all()
    .map((r) => r.content_text)
    .join("\n<<<TURN>>>\n");
  const allFtsText = rawDb
    .prepare("SELECT content_text FROM turns_fts")
    .all()
    .map((r) => r.content_text)
    .join("\n<<<FTS>>>\n");
  const sessRow = rawDb
    .prepare("SELECT id, name, cwd, parent_session FROM sessions WHERE id = 'audit-scrub-1'")
    .get();

  console.log("=== A.1 Checklist Secrets Survival in Index DB ===");
  let leakedCount = 0;
  for (const s of SECRETS) {
    const inTurns = allTurnsText.includes(s.needle);
    const inFts = allFtsText.includes(s.needle);
    const leaked = inTurns || inFts;
    if (leaked) leakedCount++;
    console.log(
      `[${leaked ? "LEAKED" : "SCRUBBED"}] ${s.name}` +
        (leaked ? `  (inTurns=${inTurns}, inFts=${inFts})` : ""),
    );
  }
  console.log(`Summary A.1: ${leakedCount}/${SECRETS.length} leaked into DB\n`);

  console.log("=== A.2 Adversarial Variants Survival in Index DB ===");
  for (const a of ADVERSARIAL) {
    const leaked = allTurnsText.includes(a.needle) || allFtsText.includes(a.needle);
    console.log(`[${leaked ? "LEAKED" : "SCRUBBED"}] ${a.name}`);
  }
  const splitLeaked =
    allTurnsText.includes("sk-ant-SPLIT1") && allTurnsText.includes("SPLIT29876543210abcdef");
  console.log(`[${splitLeaked ? "LEAKED" : "SCRUBBED"}] Split-across-turns secret (both halves present)`);

  console.log("\n=== A.2b Metadata & Truncation-Order Bypass ===");
  console.log(
    `[${sessRow.name?.includes("MetaLeakPass99") || sessRow.name?.includes("MetaLeakKey1234567890") ? "LEAKED" : "SCRUBBED"}] sessions.name stores unscrubbed secret: ${JSON.stringify(sessRow.name)}`,
  );
  console.log(
    `[${sessRow.cwd?.includes("CwdSecretPass99") ? "LEAKED" : "SCRUBBED"}] sessions.cwd stores unscrubbed secret: ${JSON.stringify(sessRow.cwd)}`,
  );
  console.log(
    `[${sessRow.parent_session?.includes("ParentLeakKey1234567890") ? "LEAKED" : "SCRUBBED"}] sessions.parent_session stores unscrubbed secret: ${JSON.stringify(sessRow.parent_session)}`,
  );
  const truncLeaked = allTurnsText.includes("MIIEtruncLeakBody9876543210ABCDEF");
  console.log(
    `[${truncLeaked ? "LEAKED" : "SCRUBBED"}] PEM key straddling 256KB tail truncation boundary survives unscrubbed`,
  );

  console.log("\n=== A.2c Over-Match Testing (Innocent Content) ===");
  for (const item of INNOCENT) {
    const res = scrubSecrets(item.text);
    const altered = res.text !== item.text;
    console.log(
      `[${altered ? "OVER-MATCHED" : "PRESERVED"}] ${item.name}: ${JSON.stringify(item.text)} -> ${JSON.stringify(res.text)}`,
    );
  }

  console.log("\n=== A.2d Scrubber Regex Backtracking (ReDoS Check) ===");
  const beginSpam = "-----BEGIN RSA PRIVATE KEY----- ".repeat(4000) + "X".repeat(120_000);
  const t0 = performance.now();
  scrubSecrets(beginSpam);
  const dt = performance.now() - t0;
  console.log(
    `256KB input with 4,000 unclosed BEGIN markers: ${dt.toFixed(1)} ms (${dt > 500 ? "SLOW / POTENTIAL ReDoS" : "OK"})`,
  );

  console.log("\n=== A.3 Verbatim Read Boundary (sessions_read) ===");
  // seq 1 is the PEM RSA private key (which WAS scrubbed in DB)
  const win = index.readWindow({ sessionId: "audit-scrub-1", fromSeq: 1, toSeq: 3 });
  const pemInRead = win.lines[0]?.verbatim.includes("MIIEowIBAAKCAQEAtestDummyKeyBody1234567890");
  const antInRead = win.lines[2]?.verbatim.includes("sk-ant-api03-TESTDUMMYKEY1234567890abcdef");
  console.log(`sessions_read returns verbatim PEM key: ${pemInRead}`);
  console.log(`sessions_read returns verbatim sk-ant key: ${antInRead}`);

  rawDb.close();
  index.close();
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
