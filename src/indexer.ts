/**
 * indexer.ts — the derived index over pi's session JSONL logs.
 *
 * Source of truth: the .jsonl files (strictly read-only, append-only).
 * This class maintains a rebuildable SQLite + FTS5 projection:
 *  - incremental, byte-offset based (growing files never trigger full re-parse)
 *  - truncation/rewrite detection with per-session rebuild
 *  - deleted session files are dropped from the index
 *  - branch-event-only tree recomputation (is_on_active_branch, branch_count, active_leaf_id)
 *  - legacy v1 (synthetic IDs) and v2 (hookMessage -> custom) support
 *  - FTS5 raw query execution with automatic literal-token punctuation fallback
 *  - hardened read-only SQLite connection for agent SQL
 *
 * No pi imports here: the whole core is testable with plain `node --test`.
 */

import { createHash } from "node:crypto";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import * as fs from "node:fs";
import * as path from "node:path";
import { SCHEMA_SQL, SCHEMA_VERSION, populateSchemaInfo, resetSchema } from "./schema.ts";
import { parseLine, truncateContent, type ParsedLine } from "./parse.ts";
import { scrubSecrets } from "./scrub.ts";
import {
  validateReadonlySql,
  runReadonlyQuery,
  DEFAULT_MAX_ROWS,
  FORBIDDEN_FUNCTIONS,
  type QueryResult,
} from "./query.ts";

export const DEFAULT_SESSION_FALLBACK_MIN_HITS = 3;
export const DEFAULT_SESSION_FALLBACK_LIMIT = 5;
export const HARD_MAX_SESSION_FALLBACK_LIMIT = 20;
export const DEFAULT_READ_MAX_LINES = 50;

export interface LogIndexOptions {
  /** path to the derived SQLite DB (created if missing) */
  dbPath: string;
  /** root dir of pi sessions (~/.pi/agent/sessions) */
  sessionsDir: string;
  /** Enable automatic session-level fallback when turn hits are thin/zero (default: true). */
  sessionFallback?: boolean;
  /** Trigger session-level fallback when turn hits < this threshold (default: 3). */
  sessionFallbackMinHits?: number;
  /** Max session candidates returned on session-level fallback (default: 5, max: 20). */
  sessionFallbackLimit?: number;
}

export interface SyncSummary {
  discovered: number;
  synced: string[];
  skippedUnchanged: number;
  rebuilt: string[];
  removed: string[];
  turnsAdded: number;
  treeRecomputes: number;
  durationMs: number;
  errors: Array<{ file: string; error: string }>;
}

export interface SearchHit {
  rank: number;
  sessionId: string;
  entryId: string | null;
  seq: number;
  ts: string | null;
  type: string;
  role: string | null;
  toolName: string | null;
  isOnActiveBranch: boolean;
  branch: "active" | "abandoned";
  snippet: string;
}

export interface SessionCandidate {
  sessionId: string;
  name: string | null;
  cwd: string | null;
  project: string | null;
  startedAt: string | null;
  updatedAt: string | null;
  totalTurns: number;
  score: number;
  matchedTurns: number;
  matchedTerms: string[];
  seqRange: [number, number];
  bestSeq: number;
  matchSummary: string;
}

export interface SearchResult {
  hits: SearchHit[];
  effectiveQuery: string;
  usedFallback: boolean;
  fallback: "session-level" | "punctuation" | null;
  usedSessionFallback: boolean;
  sessionFallbackQuery?: string;
  sessionCandidates?: SessionCandidate[];
}

export interface SessionRow {
  id: string;
  filePath: string;
  cwd: string | null;
  project: string | null;
  name: string | null;
  version: number | null;
  parentSession: string | null;
  startedAt: string | null;
  updatedAt: string | null;
  turns: number;
  userMsgs: number;
  assistantMsgs: number;
  toolResults: number;
  branchCount: number;
  activeLeafId: string | null;
}

export interface IndexStats {
  dbPath: string;
  sessionsDir: string;
  schemaVersion: string;
  sessionCount: number;
  turnCount: number;
  ftsTurnCount: number;
  fileCount: number;
  dbSizeBytes: number;
}

const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;
const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  Atomics.wait(SLEEP_BUF, 0, 0, Math.max(1, ms));
}

function isBusyError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /database is locked|database table is locked|SQLITE_BUSY|SQLITE_LOCKED/i.test(msg);
}

function isCorruptDbError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /not a database|database disk image is malformed|file is encrypted|SQLITE_NOTADB|SQLITE_CORRUPT/i.test(
    msg,
  );
}

/** Throw if `targetPath` exists (even as a dangling symlink) and is a symbolic link. */
function assertNotSymlink(targetPath: string, label = "path"): void {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`refusing symbolic link for ${label}: ${targetPath}`);
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return;
    throw e;
  }
}

const SYSTEM_ROOT_SYMLINKS = new Set(["/tmp", "/var", "/etc"]);

function isSystemRootSymlink(targetPath: string, st: fs.Stats): boolean {
  return process.platform === "darwin" && st.uid === 0 && SYSTEM_ROOT_SYMLINKS.has(targetPath);
}

/**
 * Refuse symlinks on dbPath, its -wal/-shm sidecars, and its parent directory
 * (or nearest existing ancestor if the parent directory does not yet exist).
 * Allows macOS root-owned OS symlinks (/tmp, /var) without ever chmodding them.
 */
function assertSafeDbPaths(dbPath: string): void {
  const resolved = path.resolve(dbPath);
  const dir = path.dirname(resolved);
  let cur = dir;
  while (true) {
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink() && !isSystemRootSymlink(cur, st)) {
        throw new Error(`refusing symbolic link for DB directory: ${cur}`);
      }
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") throw e;
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  assertNotSymlink(resolved, "dbPath");
  assertNotSymlink(`${resolved}-wal`, "dbPath-wal");
  assertNotSymlink(`${resolved}-shm`, "dbPath-shm");
}

function withImmediateTx<T>(db: DatabaseSync, fn: () => T, maxAttempts = 20): T {
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      db.exec("BEGIN IMMEDIATE");
    } catch (e) {
      if (isBusyError(e) && attempt + 1 < maxAttempts) {
        sleepSyncMs(15 + Math.floor(Math.random() * 35) + attempt * 10);
        continue;
      }
      throw e;
    }
    try {
      const result = fn();
      db.exec("COMMIT");
      return result;
    } catch (e) {
      try {
        db.exec("ROLLBACK");
      } catch {
        /* ignore rollback error */
      }
      if (isBusyError(e) && attempt + 1 < maxAttempts) {
        sleepSyncMs(15 + Math.floor(Math.random() * 35) + attempt * 10);
        continue;
      }
      throw e;
    }
  }
  throw new Error("database is locked after retries");
}

/** Trim any trailing incomplete multi-byte UTF-8 sequence from a truncated Buffer slice. */
function trimIncompleteUtf8Tail(buf: Buffer): Buffer {
  if (buf.length === 0) return buf;
  let i = buf.length - 1;
  // Walk back over continuation bytes (10xxxxxx)
  while (i >= 0 && (buf[i] & 0xc0) === 0x80) {
    i--;
  }
  if (i < 0) return Buffer.alloc(0);
  const lead = buf[i];
  let expectedLen = 1;
  if ((lead & 0x80) === 0x00) expectedLen = 1;
  else if ((lead & 0xe0) === 0xc0) expectedLen = 2;
  else if ((lead & 0xf0) === 0xe0) expectedLen = 3;
  else if ((lead & 0xf8) === 0xf0) expectedLen = 4;
  else return buf.subarray(0, i); // invalid lead byte
  if (buf.length - i < expectedLen) {
    return buf.subarray(0, i);
  }
  return buf;
}

/** Slice the prefix of a string without splitting a UTF-16 surrogate pair. */
function sliceUtf16HeadSafe(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  let end = maxChars;
  if (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      end -= 1;
    }
  }
  return text.slice(0, end);
}

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, "\\$&");
}

function clampFiniteInt(value: number | undefined, fallback: number, min: number, max: number): number {
  const n = value !== undefined && Number.isFinite(value) ? Math.floor(value) : fallback;
  return Math.min(Math.max(min, n), max);
}

const SQLITE_ALLOW = 0;
const SQLITE_DENY = 1;
const SQLITE_PRAGMA = 19;
const SQLITE_READ = 20;
const SQLITE_SELECT = 21;
const SQLITE_FUNCTION = 31;

/** Open a hardened read-only DatabaseSync connection (Layer 1 of SQL enforcement). */
export function openHardenedReadOnlyDb(dbPath: string): DatabaseSync {
  assertSafeDbPaths(dbPath);
  const ro = new DatabaseSync(dbPath, {
    readOnly: true,
    timeout: 5000,
    allowExtension: false,
    defensive: true,
  });
  ro.exec("PRAGMA busy_timeout = 5000;");
  ro.exec("PRAGMA query_only = ON;");
  ro.exec("PRAGMA trusted_schema = OFF;");
  ro.exec("PRAGMA temp_store = MEMORY;");

  // Feature-detect SQLite authorizer (available on newer Node 22.x/24+ builds)
  // for an additional engine-level allowlist beyond query_only & Layer 2/3.
  const maybeAuthorizable = ro as DatabaseSync & {
    setAuthorizer?: (
      cb: (actionCode: number, arg1: string | null, arg2: string | null) => number,
    ) => void;
  };
  if (typeof maybeAuthorizable.setAuthorizer === "function") {
    maybeAuthorizable.setAuthorizer((actionCode, arg1, arg2) => {
      if (actionCode === SQLITE_SELECT || actionCode === SQLITE_READ) {
        return SQLITE_ALLOW;
      }
      if (actionCode === SQLITE_FUNCTION) {
        const fn = (arg2 ?? "").toUpperCase();
        return FORBIDDEN_FUNCTIONS.has(fn) ? SQLITE_DENY : SQLITE_ALLOW;
      }
      // Allow read-only inspection of hardening pragmas (no value argument)
      if (actionCode === SQLITE_PRAGMA && arg2 === null) {
        const p = (arg1 ?? "").toLowerCase();
        if (p === "query_only" || p === "trusted_schema") return SQLITE_ALLOW;
      }
      return SQLITE_DENY;
    });
  }

  return ro;
}

/** Split a buffer into complete lines (ending in \n). */
function splitLines(buf: Buffer): { start: number; end: number }[] {
  const lines: { start: number; end: number }[] = [];
  let start = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) {
      lines.push({ start, end: i + 1 });
      start = i + 1;
    }
  }
  return lines;
}

/**
 * Build a neutralized FTS5 MATCH expression where every token becomes a
 * double-quoted literal phrase (implicit AND). Exported for explicit callers
 * and backwards compatibility.
 */
export function buildFtsQuery(input: string): string {
  const tokens: string[] = [];
  const re = /"([^"]*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(input)) !== null) {
    if (m[1] !== undefined) {
      if (m[1].length > 0) tokens.push(`"${m[1].replace(/"/g, '""')}"`);
    } else if (m[2] !== undefined) {
      tokens.push(`"${m[2].replace(/"/g, '""')}"`);
    }
  }
  return tokens.join(" ");
}

/**
 * Fallback FTS5 query builder when a raw agent query contains punctuation or
 * syntax that SQLite FTS5 rejects (e.g. `test/auth_spec.rb`, `src/index.ts:42`,
 * `route-based`, unbalanced quotes, or bare operators). Strips FTS-special
 * syntax punctuation and double-quotes each remaining literal token.
 */
export function buildFallbackFtsQuery(raw: string): string | null {
  const tokens = raw
    .replace(/\u0000/g, " ")
    .replace(/["'()*:^~]/g, " ")
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0 && !/^(?:AND|OR|NOT|NEAR)$/i.test(t));
  if (tokens.length === 0) return null;
  return tokens.map((t) => `"${t.replace(/"/g, '""')}"`).join(" ");
}

const FALLBACK_STOP_WORDS = new Set([
  "a", "an", "the", "of", "in", "on", "at", "to", "for", "with", "by", "from",
  "is", "are", "was", "were", "be", "been", "being", "do", "does", "did", "done",
  "have", "has", "had", "this", "that", "these", "those", "it", "its", "as",
  "if", "but", "so", "than", "too", "very", "just", "about", "into", "through",
  "during", "before", "after", "when", "where", "why", "how", "what", "which",
  "who", "whom", "whose", "i", "me", "my", "we", "our", "you", "your", "he",
  "him", "his", "she", "her", "hers", "they", "them", "their", "can", "could",
  "will", "would", "shall", "should", "may", "might", "must", "any", "all",
  "some", "no", "nor", "only", "own", "same", "then", "there", "here",
]);

/**
 * Extract deduplicated content tokens from a raw query for relaxed session-level
 * OR matching. Filters FTS boolean operators and English stopwords (falling back
 * to unfiltered tokens if all tokens were stopwords).
 */
export function extractRelaxedTerms(raw: string): string[] {
  const cleaned = raw
    .replace(/['’]s\b/gi, "")
    .replace(/["'’():^~,?!;]/g, " ");

  const allTokens: string[] = [];
  const seenAll = new Set<string>();
  for (const part of cleaned.split(/\s+/)) {
    // Strip leading stars (prevents FTS5 "unknown special query") and outer hyphens
    let tok = part.replace(/^\*+/, "").replace(/^-+|-+$/g, "").trim();
    if (!tok) continue;
    // Allow trailing '*' only on valid prefix tokens (>= 2 stem chars)
    if (tok.includes("*")) {
      const prefixMatch = /^([A-Za-z0-9_-]{2,})\*+$/.exec(tok);
      if (prefixMatch) {
        tok = `${prefixMatch[1]}*`;
      } else {
        tok = tok.replace(/\*+/g, "").trim();
        if (!tok) continue;
      }
    }
    if (/^(?:AND|OR|NOT|NEAR)$/i.test(tok)) continue;
    const key = tok.toLowerCase();
    if (seenAll.has(key)) continue;
    seenAll.add(key);
    allTokens.push(tok);
  }

  if (allTokens.length === 0) return [];
  const filtered = allTokens.filter((t) => {
    const bare = t.endsWith("*") ? t.slice(0, -1).toLowerCase() : t.toLowerCase();
    return bare.length >= 2 && !FALLBACK_STOP_WORDS.has(bare);
  });
  const chosen = filtered.length > 0 ? filtered : allTokens;
  return chosen.slice(0, 12);
}

function formatFtsTerm(term: string): string {
  if (/^[A-Za-z0-9_]{2,}\*$/.test(term)) return term;
  return `"${term.replace(/"/g, '""')}"`;
}

/**
 * Build a relaxed OR FTS5 query for session-level rollup from a raw agent query.
 */
export function buildSessionFallbackQuery(
  raw: string,
): { query: string; terms: string[]; ftsTerms: string[] } | null {
  const terms = extractRelaxedTerms(raw);
  if (terms.length === 0) return null;
  const ftsTerms = terms.map(formatFtsTerm);
  return { query: ftsTerms.join(" OR "), terms, ftsTerms };
}

/** Derive a stable fallback session ID from `<timestamp>_<id>.jsonl`. */
export function deriveSessionIdFromFilename(filePath: string): string {
  const name = path.basename(filePath, ".jsonl");
  const idx = name.indexOf("_");
  if (idx >= 0 && idx + 1 < name.length) {
    return name.slice(idx + 1);
  }
  return `file:${path.basename(filePath)}`;
}

const HIGHLIGHT_OPEN = "\uE000";
const HIGHLIGHT_CLOSE = "\uE001";

/** Slice a string range without splitting a UTF-16 surrogate pair at either boundary. */
function sliceUtf16RangeSafe(text: string, from: number, to: number): string {
  let start = Math.max(0, from);
  let end = Math.min(text.length, to);
  if (start > 0 && start < text.length) {
    const code = text.charCodeAt(start);
    if (code >= 0xdc00 && code <= 0xdfff) start += 1;
  }
  if (end > start && end < text.length) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) end -= 1;
  }
  return text.slice(start, end);
}

/**
 * Compute a ~context window around the first unambiguous highlight sentinel,
 * then render sentinels as `[` / `]`. Immune to literal `[` prefixes such as
 * `[tool-result ...]`, `[thinking]`, `[compaction-summary]`, and code arrays.
 */
function makeSnippet(highlighted: string, radiusBefore = 130, radiusAfter = 220): string {
  const idx = highlighted.indexOf(HIGHLIGHT_OPEN);
  let windowText: string;
  if (idx === -1) {
    const maxLen = radiusBefore + radiusAfter;
    windowText =
      highlighted.length > maxLen
        ? `${sliceUtf16HeadSafe(highlighted, maxLen)}…`
        : highlighted;
  } else {
    const from = Math.max(0, idx - radiusBefore);
    const to = Math.min(highlighted.length, idx + radiusAfter);
    const body = sliceUtf16RangeSafe(highlighted, from, to);
    windowText = `${from > 0 ? "…" : ""}${body}${to < highlighted.length ? "…" : ""}`;
  }
  return windowText.replaceAll(HIGHLIGHT_OPEN, "[").replaceAll(HIGHLIGHT_CLOSE, "]");
}

interface SyncFileDetail {
  status: "synced" | "rebuilt" | "unchanged" | "removed";
  turnsAdded: number;
  treeRecomputed: boolean;
}

export class LogIndex {
  private db: DatabaseSync | null = null;
  private roDb: DatabaseSync | null = null;
  private closed = false;
  private opts: LogIndexOptions;
  private sessionFallback: boolean;
  private sessionFallbackMinHits: number;
  private sessionFallbackLimit: number;

  constructor(opts: LogIndexOptions) {
    if (!opts.dbPath || !opts.sessionsDir) throw new Error("dbPath and sessionsDir required");
    this.opts = opts;
    this.sessionFallback = opts.sessionFallback ?? true;
    this.sessionFallbackMinHits = clampFiniteInt(
      opts.sessionFallbackMinHits,
      DEFAULT_SESSION_FALLBACK_MIN_HITS,
      1,
      20,
    );
    this.sessionFallbackLimit = clampFiniteInt(
      opts.sessionFallbackLimit,
      DEFAULT_SESSION_FALLBACK_LIMIT,
      1,
      HARD_MAX_SESSION_FALLBACK_LIMIT,
    );
  }

  getDbPath(): string {
    return this.opts.dbPath;
  }

  getSessionsDir(): string {
    return this.opts.sessionsDir;
  }

  isSessionFallbackEnabled(): boolean {
    return this.sessionFallback;
  }

  getSessionFallbackMinHits(): number {
    return this.sessionFallbackMinHits;
  }

  getSessionFallbackLimit(): number {
    return this.sessionFallbackLimit;
  }

  // ---------- lifecycle ----------

  private hardenFilePermissions(): void {
    for (const suffix of ["", "-wal", "-shm"]) {
      const p = `${this.opts.dbPath}${suffix}`;
      try {
        const st = fs.lstatSync(p);
        if (!st.isSymbolicLink()) {
          fs.chmodSync(p, 0o600);
        }
      } catch {
        // Ignore ENOENT or filesystems without POSIX chmod
      }
    }
  }

  private unlinkDbFiles(): void {
    try {
      this.roDb?.close();
    } catch {
      /* ignore */
    }
    try {
      this.db?.close();
    } catch {
      /* ignore */
    }
    this.roDb = null;
    this.db = null;
    assertSafeDbPaths(this.opts.dbPath);
    for (const suffix of ["", "-wal", "-shm"]) {
      const p = `${this.opts.dbPath}${suffix}`;
      assertNotSymlink(p, `db${suffix || "Path"}`);
      fs.rmSync(p, { force: true });
    }
  }

  private realSessionsRoot(): string | null {
    try {
      return fs.realpathSync(this.opts.sessionsDir);
    } catch {
      return null;
    }
  }

  private isContainedSessionFile(filePath: string, realRoot: string | null): boolean {
    if (!realRoot) return false;
    try {
      const lst = fs.lstatSync(filePath);
      if (lst.isSymbolicLink() || !lst.isFile()) return false;
      const realTarget = fs.realpathSync(filePath);
      return realTarget.startsWith(realRoot + path.sep);
    } catch {
      return false;
    }
  }

  /** Open (lazily) the write connection and ensure schema. Idempotent; auto-heals corrupt/incomplete DBs. */
  open(allowCorruptRecovery = true): DatabaseSync {
    if (this.closed) throw new Error("LogIndex is closed");
    if (this.db) return this.db;

    // Refuse symlinks on DB path, sidecars, and parent dir before touching anything.
    assertSafeDbPaths(this.opts.dbPath);

    const dir = path.dirname(path.resolve(this.opts.dbPath));
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      const dirSt = fs.lstatSync(dir);
      if (dirSt.isSymbolicLink()) {
        if (!isSystemRootSymlink(dir, dirSt)) {
          throw new Error(`refusing symbolic link for DB directory: ${dir}`);
        }
      } else if (dir !== "/tmp" && dir !== "/private/tmp") {
        fs.chmodSync(dir, 0o700);
      }
    } catch (e) {
      if ((e as Error).message?.startsWith("refusing symbolic link")) throw e;
      // Best-effort permission hardening on filesystems without POSIX chmod
    }

    // Pre-create DB file with O_NOFOLLOW and 0600 to close any umask race window.
    try {
      const fd = fs.openSync(
        this.opts.dbPath,
        fs.constants.O_CREAT | fs.constants.O_RDWR | O_NOFOLLOW,
        0o600,
      );
      fs.closeSync(fd);
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code === "ELOOP") {
        throw new Error(`refusing symbolic link for dbPath: ${this.opts.dbPath}`);
      }
      throw e;
    }

    let db: DatabaseSync | null = null;
    try {
      db = new DatabaseSync(this.opts.dbPath, { timeout: 5000 });
      // Set busy_timeout BEFORE WAL pragma so concurrent cold starts wait cleanly.
      db.exec("PRAGMA busy_timeout = 5000");

      for (let attempt = 0; attempt < 15; attempt++) {
        try {
          db.exec("PRAGMA journal_mode = WAL");
          break;
        } catch (e) {
          if (isBusyError(e) && attempt + 1 < 15) {
            sleepSyncMs(15 + Math.floor(Math.random() * 35) + attempt * 10);
            continue;
          }
          throw e;
        }
      }

      withImmediateTx(db, () => {
        const expectedTables = ["sessions", "turns", "turns_fts", "files", "index_meta", "schema_info"];
        const tableRow = db!
          .prepare(
            `SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name IN (${expectedTables
              .map(() => "?")
              .join(",")})`,
          )
          .get(...expectedTables) as { n: number };
        const existingTableCount = Number(tableRow?.n ?? 0);

        let existingVersion: string | null = null;
        try {
          const cur = db!
            .prepare("SELECT value FROM index_meta WHERE key = 'schema_version'")
            .get() as { value?: string } | undefined;
          if (cur?.value) existingVersion = cur.value;
        } catch {
          existingVersion = null;
        }

        const needsReset =
          (existingVersion !== SCHEMA_VERSION && existingTableCount > 0) ||
          (existingVersion === SCHEMA_VERSION && existingTableCount < expectedTables.length);

        if (needsReset) {
          resetSchema(db!);
        }

        db!.exec(SCHEMA_SQL);

        if (existingVersion !== SCHEMA_VERSION || needsReset) {
          db!.exec("DELETE FROM index_meta");
          db!
            .prepare("INSERT INTO index_meta (key, value) VALUES ('schema_version', ?)")
            .run(SCHEMA_VERSION);
          populateSchemaInfo(db!);
        }
      });

      this.db = db;
      this.hardenFilePermissions();
      return db;
    } catch (e) {
      try {
        db?.close();
      } catch {
        /* ignore */
      }
      if (allowCorruptRecovery && isCorruptDbError(e)) {
        console.error(
          `[pi-log-memory] corrupt index DB detected (${(e as Error).message}); recreating cleanly`,
        );
        this.unlinkDbFiles();
        return this.open(false);
      }
      throw e;
    }
  }

  private ensureOpen(): DatabaseSync {
    return this.open();
  }

  /** Hardened read-only connection for agent SQL (layer 1 of read-only enforcement). */
  private readOnlyDb(): DatabaseSync {
    if (this.closed) throw new Error("LogIndex is closed");
    if (this.roDb) return this.roDb;
    this.open(); // DB must exist
    this.roDb = openHardenedReadOnlyDb(this.opts.dbPath);
    return this.roDb;
  }

  close(): void {
    try {
      this.roDb?.close();
    } catch {
      /* ignore */
    }
    try {
      this.db?.close();
    } catch {
      /* ignore */
    }
    this.roDb = null;
    this.db = null;
    this.closed = true;
  }

  /** Re-open after close() (used by tests and reload lifecycle). */
  reopen(): void {
    this.closed = false;
  }

  /**
   * Drop and recreate the derived SQLite index from scratch, then re-sync all
   * discovered session files. Never touches the source JSONL logs. Uses an
   * in-place transactional reset on healthy DBs so concurrent readers/writers
   * never lose their WAL/SHM files, falling back to unlink+recreate only when
   * the existing DB file is corrupt or unreadable.
   */
  rebuild(): SyncSummary {
    if (this.closed) throw new Error("LogIndex is closed");
    try {
      const db = this.open(false);
      try {
        this.roDb?.close();
      } catch {
        /* ignore */
      }
      this.roDb = null;
      withImmediateTx(db, () => {
        resetSchema(db);
        db.exec(SCHEMA_SQL);
        db.prepare("INSERT INTO index_meta (key, value) VALUES ('schema_version', ?)").run(
          SCHEMA_VERSION,
        );
        populateSchemaInfo(db);
      });
      this.hardenFilePermissions();
    } catch (e) {
      if (isCorruptDbError(e)) {
        this.unlinkDbFiles();
        this.open(false);
      } else {
        throw e;
      }
    }
    return this.syncAll();
  }

  getStats(): IndexStats {
    const db = this.ensureOpen();
    const sRow = db.prepare("SELECT COUNT(*) AS n FROM sessions").get() as { n: number };
    const tRow = db.prepare("SELECT COUNT(*) AS n FROM turns").get() as { n: number };
    // turns_fts is an external-content FTS5 table; turns_fts_docsize tracks the
    // exact set of rows actually indexed in FTS (excluding unsearchable rows).
    const ftsRow = db
      .prepare("SELECT COUNT(*) AS n FROM turns_fts_docsize")
      .get() as { n: number };
    const fRow = db.prepare("SELECT COUNT(*) AS n FROM files").get() as { n: number };
    let dbSizeBytes = 0;
    try {
      dbSizeBytes = fs.statSync(this.opts.dbPath).size;
    } catch {
      dbSizeBytes = 0;
    }
    return {
      dbPath: this.opts.dbPath,
      sessionsDir: this.opts.sessionsDir,
      schemaVersion: SCHEMA_VERSION,
      sessionCount: Number(sRow.n),
      turnCount: Number(tRow.n),
      ftsTurnCount: Number(ftsRow.n),
      fileCount: Number(fRow.n),
      dbSizeBytes,
    };
  }

  // ---------- discovery + sync ----------

  /**
   * Find all session JSONL files under sessionsDir (one level of subdirs).
   * Strictly rejects symlinks and enforces realpath containment within sessionsDir.
   */
  discover(): string[] {
    const out: string[] = [];
    const realRoot = this.realSessionsRoot();
    if (!realRoot) return out;
    let dirs: string[];
    try {
      dirs = fs.readdirSync(this.opts.sessionsDir);
    } catch {
      return out;
    }
    for (const d of dirs.sort()) {
      const dir = path.join(this.opts.sessionsDir, d);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(dir);
      } catch {
        continue;
      }
      if (st.isSymbolicLink() || !st.isDirectory()) continue;
      let realDir: string;
      try {
        realDir = fs.realpathSync(dir);
      } catch {
        continue;
      }
      if (!realDir.startsWith(realRoot + path.sep)) continue;

      let files: string[];
      try {
        files = fs.readdirSync(dir);
      } catch {
        continue;
      }
      for (const f of files.sort()) {
        if (!f.endsWith(".jsonl")) continue;
        const filePath = path.join(dir, f);
        if (this.isContainedSessionFile(filePath, realRoot)) {
          out.push(filePath);
        }
      }
    }
    return out;
  }

  /**
   * Full sync pass: discover files, drop vanished ones, sync changed ones.
   * Unchanged files are skipped by a cheap stat comparison. Safe to call
   * before every tool invocation ("delta sync"). Synchronous; use
   * syncAllAsync() from the extension so the event loop keeps breathing.
   */
  syncAll(): SyncSummary {
    const startMs = Date.now();
    const db = this.ensureOpen();
    const summary: SyncSummary = {
      discovered: 0,
      synced: [],
      skippedUnchanged: 0,
      rebuilt: [],
      removed: [],
      turnsAdded: 0,
      treeRecomputes: 0,
      durationMs: 0,
      errors: [],
    };
    const found = this.discover();
    summary.discovered = found.length;
    const foundSet = new Set(found);

    // Drop index rows for files that no longer exist.
    const known = db
      .prepare("SELECT path FROM files")
      .all()
      .map((r) => (r as { path: string }).path);
    for (const p of known) {
      if (!foundSet.has(p)) {
        try {
          this.removeSessionForFile(p);
          summary.removed.push(p);
        } catch (e) {
          summary.errors.push({ file: p, error: (e as Error).message });
        }
      }
    }

    for (const file of found) {
      try {
        const res = this.syncFileDetailed(file);
        summary.turnsAdded += res.turnsAdded;
        if (res.treeRecomputed) summary.treeRecomputes++;
        if (res.status === "synced") summary.synced.push(file);
        else if (res.status === "rebuilt") summary.rebuilt.push(file);
        else if (res.status === "removed") summary.removed.push(file);
        else summary.skippedUnchanged++;
      } catch (e) {
        summary.errors.push({ file, error: (e as Error).message });
      }
    }
    summary.durationMs = Date.now() - startMs;
    return summary;
  }

  /** Async variant: same pass, but yields to the event loop between files
   *  so a big session tree can't stall the TUI at startup. */
  async syncAllAsync(): Promise<SyncSummary> {
    const startMs = Date.now();
    const found = this.discover();
    const summary: SyncSummary = {
      discovered: found.length,
      synced: [],
      skippedUnchanged: 0,
      rebuilt: [],
      removed: [],
      turnsAdded: 0,
      treeRecomputes: 0,
      durationMs: 0,
      errors: [],
    };
    this.open();
    const foundSet = new Set(found);
    const known = (this.db as DatabaseSync)
      .prepare("SELECT path FROM files")
      .all()
      .map((r) => (r as { path: string }).path);
    for (const p of known) {
      if (!foundSet.has(p)) {
        try {
          this.removeSessionForFile(p);
          summary.removed.push(p);
        } catch (e) {
          summary.errors.push({ file: p, error: (e as Error).message });
        }
      }
    }
    for (const file of found) {
      if (this.closed) break;
      try {
        const res = this.syncFileDetailed(file);
        summary.turnsAdded += res.turnsAdded;
        if (res.treeRecomputed) summary.treeRecomputes++;
        if (res.status === "synced") summary.synced.push(file);
        else if (res.status === "rebuilt") summary.rebuilt.push(file);
        else if (res.status === "removed") summary.removed.push(file);
        else summary.skippedUnchanged++;
      } catch (e) {
        summary.errors.push({ file, error: (e as Error).message });
      }
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    summary.durationMs = Date.now() - startMs;
    return summary;
  }

  /** Sync one file. Returns "synced" | "rebuilt" | "unchanged" | "removed". */
  syncFile(filePath: string): "synced" | "rebuilt" | "unchanged" | "removed" {
    return this.syncFileDetailed(filePath).status;
  }

  private syncFileDetailed(filePath: string): SyncFileDetail {
    const db = this.ensureOpen();
    let st: fs.Stats;
    try {
      st = fs.lstatSync(filePath);
    } catch {
      this.removeSessionForFile(filePath);
      return { status: "removed", turnsAdded: 0, treeRecomputed: false };
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      return { status: "unchanged", turnsAdded: 0, treeRecomputed: false };
    }
    if (!this.isContainedSessionFile(filePath, this.realSessionsRoot())) {
      return { status: "unchanged", turnsAdded: 0, treeRecomputed: false };
    }

    const mtimeMs = Math.floor(st.mtimeMs);
    const ino = Number.isFinite(st.ino) ? Math.floor(st.ino) : null;

    // Cheap lock-free fast path when file size, mtime, and inode match last observed state.
    // Compares st.size against fastRow.size (not parsed_bytes) so files with a stalled
    // partial trailing line don't re-enter a write transaction on every delta sync.
    const fastRow = db
      .prepare("SELECT size, parsed_bytes, parsed_lines, mtime_ms, ino FROM files WHERE path = ?")
      .get(filePath) as
      | { size: number; parsed_bytes: number; parsed_lines: number; mtime_ms: number; ino: number | null }
      | undefined;
    if (
      fastRow &&
      st.size === fastRow.size &&
      mtimeMs === fastRow.mtime_ms &&
      (fastRow.ino == null || ino === fastRow.ino)
    ) {
      return { status: "unchanged", turnsAdded: 0, treeRecomputed: false };
    }

    // Serialize check + reset + ingest inside ONE BEGIN IMMEDIATE transaction (FIND-03).
    const detail = withImmediateTx(db, (): SyncFileDetail => {
      const row = db
        .prepare("SELECT size, parsed_bytes, parsed_lines, mtime_ms, ino FROM files WHERE path = ?")
        .get(filePath) as
        | { size: number; parsed_bytes: number; parsed_lines: number; mtime_ms: number; ino: number | null }
        | undefined;

      const inodeChanged = Boolean(row && row.ino != null && ino != null && ino !== row.ino);
      const needsRebuild =
        !row ||
        inodeChanged ||
        st.size < row.parsed_bytes ||
        (st.size === row.parsed_bytes && mtimeMs !== row.mtime_ms);

      if (
        row &&
        !needsRebuild &&
        st.size === row.size &&
        mtimeMs === row.mtime_ms
      ) {
        return { status: "unchanged", turnsAdded: 0, treeRecomputed: false };
      }

      if (needsRebuild) {
        this.resetFileStateInTx(filePath, row ? this.sessionIdsForFile(filePath) : []);
        const buf = readWholeFile(filePath, st.size);
        const res = this.ingestInTx(filePath, buf, 0, 0, st.size, mtimeMs, ino);
        return {
          status: "rebuilt",
          turnsAdded: res.turnsAdded,
          treeRecomputed: res.treeRecomputed,
        };
      }

      const fd = fs.openSync(filePath, fs.constants.O_RDONLY | O_NOFOLLOW);
      let slice: Buffer;
      try {
        const length = st.size - row!.parsed_bytes;
        const buf = Buffer.allocUnsafe(length);
        let read = 0;
        while (read < length) {
          const n = fs.readSync(fd, buf, read, length - read, row!.parsed_bytes + read);
          if (n <= 0) break;
          read += n;
        }
        slice = buf.subarray(0, read);
      } finally {
        fs.closeSync(fd);
      }
      const res = this.ingestInTx(
        filePath,
        slice,
        row!.parsed_bytes,
        row!.parsed_lines,
        st.size,
        mtimeMs,
        ino,
      );
      return {
        status: "synced",
        turnsAdded: res.turnsAdded,
        treeRecomputed: res.treeRecomputed,
      };
    });

    if (detail.status !== "unchanged") {
      this.hardenFilePermissions();
    }
    return detail;
  }

  private sessionIdsForFile(filePath: string): string[] {
    const rows = this.db!
      .prepare("SELECT id FROM sessions WHERE file_path = ?")
      .all(filePath) as { id: string }[];
    return rows.map((r) => r.id);
  }

  /** Delete index rows belonging to `sessionIds` (must be called inside an active transaction). */
  private deleteSessionRowsInTx(sessionIds: string[]): void {
    const db = this.db!;
    if (sessionIds.length === 0) return;
    const placeholders = sessionIds.map(() => "?").join(",");
    // Canonical FTS5 external-content deletion: only delete rowids that were
    // actually inserted into turns_fts (tracked by turns_fts_docsize), so
    // unsearchable rows (e.g. system messages) never corrupt the FTS doc count.
    db.prepare(
      `INSERT INTO turns_fts(turns_fts, rowid, content_text)
       SELECT 'delete', t.rowid, t.content_text
       FROM turns t
       JOIN turns_fts_docsize d ON d.id = t.rowid
       WHERE t.session_id IN (${placeholders})`,
    ).run(...sessionIds);
    db.prepare(`DELETE FROM turns WHERE session_id IN (${placeholders})`).run(...sessionIds);
    db.prepare(`DELETE FROM sessions WHERE id IN (${placeholders})`).run(...sessionIds);
  }

  private resetFileStateInTx(filePath: string, sessionIds: string[]): void {
    this.deleteSessionRowsInTx(sessionIds);
    this.db!.prepare("DELETE FROM files WHERE path = ?").run(filePath);
  }

  private removeSessionForFile(filePath: string): void {
    const db = this.ensureOpen();
    withImmediateTx(db, () => {
      const sessionIds = this.sessionIdsForFile(filePath);
      this.resetFileStateInTx(filePath, sessionIds);
    });
  }

  /**
   * Ensure `candidateId` is not already owned by a different source file.
   * If a user copied/duplicated a JSONL file inside sessionsDir, disambiguate
   * deterministically by file path hash so neither file steals the other's
   * turns or fails on UNIQUE(session_id, seq).
   */
  private resolveUniqueSessionIdInTx(candidateId: string, filePath: string): string {
    const owner = this.db!
      .prepare("SELECT file_path FROM sessions WHERE id = ?")
      .get(candidateId) as { file_path: string } | undefined;
    if (!owner || owner.file_path === filePath) return candidateId;
    const suffix = createHash("sha256").update(filePath).digest("hex").slice(0, 8);
    return `${candidateId}#${suffix}`;
  }

  /**
   * Core ingestion: walk complete lines in `buf` (which starts at
   * `baseOffset` in the file), starting at line index `startSeq`.
   * Must be invoked inside an active BEGIN IMMEDIATE transaction.
   */
  private ingestInTx(
    filePath: string,
    buf: Buffer,
    baseOffset: number,
    startSeq: number,
    fileSize: number,
    mtimeMs: number,
    ino: number | null,
  ): { turnsAdded: number; treeRecomputed: boolean } {
    const db = this.db!;
    const lines = splitLines(buf);
    if (lines.length === 0 && buf.length === 0) {
      this.updateFilesRow(filePath, fileSize, baseOffset, startSeq, mtimeMs, ino);
      return { turnsAdded: 0, treeRecomputed: false };
    }

    // Trailing partial line (no final \n): consume it only if it parses as a
    // complete JSON object. Valid JSON is structurally complete, so this is
    // safe; garbage left mid-write stays unconsumed for the next sync.
    if (buf.length > 0 && buf[buf.length - 1] !== 0x0a) {
      const tailStart = lines.length ? lines[lines.length - 1].end : 0;
      try {
        const obj = JSON.parse(buf.subarray(tailStart, buf.length).toString("utf8"));
        if (obj && typeof obj === "object" && !Array.isArray(obj)) {
          lines.push({ start: tailStart, end: buf.length });
        }
      } catch {
        // leave unconsumed; parsed_bytes stops before the tail
      }
    }

    // On an append chunk the header line is not re-parsed; resolve the
    // session id and previous active leaf from the existing index row instead.
    const existing = db
      .prepare("SELECT id, active_leaf_id FROM sessions WHERE file_path = ? LIMIT 1")
      .get(filePath) as { id: string; active_leaf_id: string | null } | undefined;
    let sessionId: string | null = existing?.id ?? null;
    let prevEntryId: string | null = existing?.active_leaf_id ?? null;
    let sessionRowEnsured = Boolean(existing);
    let seq = startSeq;
    let consumedBytes = baseOffset;
    let updatedTs: string | null = null;
    let turnsAdded = 0;
    let branchingDetected = false;
    let treeRecomputed = false;
    const counts = { user: 0, assistant: 0, toolResults: 0 };
    let newName: string | null = null;

    const insertTurn = db.prepare(
      `INSERT INTO turns (session_id, entry_id, parent_id, seq, byte_offset, byte_len, ts, type, role, tool_name, is_on_active_branch, chars, content_text)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
    );
    const insertFts = db.prepare(
      "INSERT INTO turns_fts (rowid, content_text) VALUES (?, ?)",
    );

    for (const line of lines) {
      let raw = buf.subarray(line.start, line.end).toString("utf8");
      const byteOffset = consumedBytes;
      const byteLen = line.end - line.start;

      // FIND-10: a leading bare newline appended after an already-consumed
      // non-newline-terminated JSON line must advance byte offset without
      // incrementing seq.
      if (baseOffset > 0 && seq === startSeq && raw.trim().length === 0) {
        consumedBytes += byteLen;
        continue;
      }

      // FIND-08: strip UTF-8 BOM on line 0 so the session header parses cleanly.
      if (seq === 0 && raw.charCodeAt(0) === 0xfeff) {
        raw = raw.slice(1);
      }

      // FIND-01: skip truncation in parseLine so secrets (e.g. PEM keys straddling
      // the 256 KB boundary) are scrubbed BEFORE tail-truncation.
      const parsed: ParsedLine = parseLine(raw, { seq, prevEntryId, skipTruncate: true });

      if (parsed.ok && parsed.type === "session" && parsed.header && !sessionId) {
        const rawId = parsed.header.id || deriveSessionIdFromFilename(filePath);
        sessionId = this.resolveUniqueSessionIdInTx(rawId, filePath);
        this.upsertSessionHeader(filePath, { ...parsed.header, id: sessionId });
        sessionRowEnsured = true;
      }
      if (parsed.sessionUpdate?.name !== undefined) {
        // FIND-01: scrub session metadata name before storing in sessions.name.
        newName = scrubSecrets(parsed.sessionUpdate.name).text;
      }
      if (parsed.ts && (!updatedTs || parsed.ts > updatedTs)) updatedTs = parsed.ts;

      if (parsed.ok && parsed.type !== "session") {
        if (!sessionId) {
          sessionId = this.resolveUniqueSessionIdInTx(deriveSessionIdFromFilename(filePath), filePath);
        }
        if (!sessionRowEnsured) {
          db.prepare(
            `INSERT OR IGNORE INTO sessions (id, file_path, cwd, project, version, started_at, updated_at)
             VALUES (?, ?, NULL, ?, 1, ?, ?)`,
          ).run(sessionId, filePath, projectSlug(filePath), parsed.ts, parsed.ts);
          sessionRowEnsured = true;
        }

        // Branch-event detection: non-linear parentId (branch switch or multi-root).
        if (prevEntryId !== null && parsed.parentId !== prevEntryId) {
          branchingDetected = true;
        }

        const role = parsed.role;
        if (role === "user") counts.user++;
        else if (role === "assistant") counts.assistant++;
        else if (role === "toolResult") counts.toolResults++;

        // Scrub BEFORE tail-truncating so straddling secrets are fully redacted.
        const scrubbedText = truncateContent(scrubSecrets(parsed.content).text);
        const info = insertTurn.run(
          sessionId,
          parsed.entryId,
          parsed.parentId,
          seq,
          byteOffset,
          byteLen,
          parsed.ts,
          parsed.type,
          role,
          parsed.toolName,
          scrubbedText.length,
          scrubbedText,
        );
        const rowid = Number(info.lastInsertRowid);
        if (parsed.searchable && scrubbedText.length > 0) {
          insertFts.run(rowid, scrubbedText);
        }
        if (parsed.entryId !== null) {
          prevEntryId = parsed.entryId;
        }
        turnsAdded++;
      }
      seq++;
      consumedBytes = consumedBytes + byteLen;
    }

    if (sessionId && sessionRowEnsured) {
      db.prepare(
        `UPDATE sessions SET
           name = COALESCE(?, name),
           updated_at = CASE
             WHEN ? IS NULL THEN updated_at
             WHEN updated_at IS NULL OR ? > updated_at THEN ?
             ELSE updated_at
           END,
           turns = turns + ?,
           user_msgs = user_msgs + ?,
           assistant_msgs = assistant_msgs + ?,
           tool_results = tool_results + ?,
           active_leaf_id = COALESCE(?, active_leaf_id)
         WHERE id = ?`,
      ).run(
        newName,
        updatedTs,
        updatedTs,
        updatedTs,
        turnsAdded,
        counts.user,
        counts.assistant,
        counts.toolResults,
        prevEntryId,
        sessionId,
      );

      // Recompute active-branch flags ONLY when a branch event was observed.
      if (branchingDetected) {
        this.recomputeTreeFlags(sessionId);
        treeRecomputed = true;
      }
    }

    this.updateFilesRow(filePath, fileSize, consumedBytes, seq, mtimeMs, ino);
    return { turnsAdded, treeRecomputed };
  }

  /**
   * Recompute is_on_active_branch, sessions.branch_count, and sessions.active_leaf_id
   * for a single session. Runs in O(turns_in_session) in memory and only updates
   * rows whose flag actually changed (zero FTS churn).
   */
  private recomputeTreeFlags(sessionId: string): void {
    const db = this.db!;
    const rows = db
      .prepare(
        `SELECT rowid, seq, entry_id, parent_id, is_on_active_branch
         FROM turns
         WHERE session_id = ?
         ORDER BY seq ASC`,
      )
      .all(sessionId) as Array<{
      rowid: number;
      seq: number;
      entry_id: string | null;
      parent_id: string | null;
      is_on_active_branch: number;
    }>;

    if (rows.length === 0) return;

    const byEntryId = new Map<string, (typeof rows)[number]>();
    const hasChild = new Set<string>();
    for (const r of rows) {
      if (r.entry_id) byEntryId.set(r.entry_id, r);
      if (r.parent_id) hasChild.add(r.parent_id);
    }

    // Active leaf is the latest entry in the session file.
    const activeLeaf = rows[rows.length - 1];
    const activeRowids = new Set<number>();
    const visitedIds = new Set<string>();
    let cur: (typeof rows)[number] | undefined = activeLeaf;
    while (cur) {
      activeRowids.add(cur.rowid);
      if (cur.entry_id) {
        if (visitedIds.has(cur.entry_id)) break;
        visitedIds.add(cur.entry_id);
      }
      cur = cur.parent_id ? byEntryId.get(cur.parent_id) : undefined;
    }

    // Count distinct leaf nodes in the session tree.
    let leafCount = 0;
    for (const r of rows) {
      if (r.entry_id && !hasChild.has(r.entry_id)) {
        leafCount++;
      }
    }
    const branchCount = Math.max(1, leafCount);

    const updateTurn = db.prepare("UPDATE turns SET is_on_active_branch = ? WHERE rowid = ?");
    for (const r of rows) {
      const nextActive = activeRowids.has(r.rowid) ? 1 : 0;
      if (r.is_on_active_branch !== nextActive) {
        updateTurn.run(nextActive, r.rowid);
      }
    }

    db.prepare("UPDATE sessions SET branch_count = ?, active_leaf_id = ? WHERE id = ?").run(
      branchCount,
      activeLeaf.entry_id,
      sessionId,
    );
  }

  private upsertSessionHeader(filePath: string, header: NonNullable<ParsedLine["header"]>): void {
    const scrubbedCwd = header.cwd ? scrubSecrets(header.cwd).text : null;
    const scrubbedParent = header.parentSession ? scrubSecrets(header.parentSession).text : null;
    this.db!.prepare(
      `INSERT INTO sessions (id, file_path, cwd, project, version, parent_session, started_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         file_path = excluded.file_path,
         cwd = COALESCE(excluded.cwd, sessions.cwd),
         project = excluded.project,
         version = COALESCE(excluded.version, sessions.version),
         parent_session = COALESCE(excluded.parent_session, sessions.parent_session),
         started_at = COALESCE(sessions.started_at, excluded.started_at)`,
    ).run(
      header.id,
      filePath,
      scrubbedCwd,
      projectSlug(filePath),
      header.version,
      scrubbedParent,
      header.timestamp,
      header.timestamp,
    );
  }

  private updateFilesRow(
    filePath: string,
    size: number,
    parsedBytes: number,
    parsedLines: number,
    mtimeMs: number,
    ino: number | null,
  ): void {
    this.db!.prepare(
      `INSERT INTO files (path, size, parsed_bytes, parsed_lines, mtime_ms, ino, last_sync_ms)
       VALUES (?, ?, ?, ?, ?, ?, strftime('%s','now') * 1000)
       ON CONFLICT(path) DO UPDATE SET
         size = excluded.size,
         parsed_bytes = excluded.parsed_bytes,
         parsed_lines = excluded.parsed_lines,
         mtime_ms = excluded.mtime_ms,
         ino = excluded.ino,
         last_sync_ms = excluded.last_sync_ms`,
    ).run(filePath, size, parsedBytes, parsedLines, mtimeMs, ino);
  }

  // ---------- agent-facing queries ----------

  listSessions(opts?: {
    project?: string;
    nameContains?: string;
    since?: string;
    limit?: number;
  }): SessionRow[] {
    this.ensureOpen();
    const clauses: string[] = [];
    const args: SQLInputValue[] = [];
    if (opts?.project) {
      clauses.push("project = ?");
      args.push(opts.project);
    }
    if (opts?.nameContains) {
      clauses.push("name LIKE ? ESCAPE '\\'");
      args.push(`%${escapeLikePattern(opts.nameContains)}%`);
    }
    if (opts?.since) {
      clauses.push("updated_at >= ?");
      args.push(opts.since);
    }
    const limit = clampFiniteInt(opts?.limit, 50, 1, 500);
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this.db!
      .prepare(
        `SELECT id, file_path AS filePath, cwd, project, name, version,
                parent_session AS parentSession, started_at AS startedAt,
                updated_at AS updatedAt, turns, user_msgs AS userMsgs,
                assistant_msgs AS assistantMsgs, tool_results AS toolResults,
                branch_count AS branchCount, active_leaf_id AS activeLeafId
         FROM sessions ${where}
         ORDER BY updated_at DESC, id DESC
         LIMIT ?`,
      )
      .all(...args, limit) as unknown as SessionRow[];
    return rows;
  }

  /**
   * Session-level BM25 rollup over a relaxed OR query. Aggregates turn hits per
   * session using exact Porter-stemmed distinct-term coverage, top-3 weighted
   * turn BM25 scores, and log-density boost so broad/cross-turn queries surface
   * the strongest sessions for whole-session reading.
   */
  private searchSessionsFallback(
    rawQuery: string,
    opts: { activeBranchOnly?: boolean; limit: number },
  ): { query: string; candidates: SessionCandidate[] } {
    const built = buildSessionFallbackQuery(rawQuery);
    if (!built) {
      return { query: "", candidates: [] };
    }
    const { query, terms, ftsTerms } = built;
    const db = this.db!;

    const args: SQLInputValue[] = [HIGHLIGHT_OPEN, HIGHLIGHT_CLOSE, query];
    let sql = `SELECT bm25(turns_fts) AS rank,
                      t.session_id AS sessionId,
                      t.seq AS seq,
                      snippet(turns_fts, 0, ?, ?, '…', 24) AS hl
               FROM turns_fts
               JOIN turns t ON t.rowid = turns_fts.rowid
               WHERE turns_fts MATCH ?`;
    if (opts.activeBranchOnly) {
      sql += " AND t.is_on_active_branch = 1";
    }
    sql += " ORDER BY rank LIMIT 250";

    let rows: Array<{ rank: number; sessionId: string; seq: number; hl: string }>;
    try {
      rows = db.prepare(sql).all(...args) as typeof rows;
    } catch {
      return { query, candidates: [] };
    }
    if (rows.length === 0) {
      return { query, candidates: [] };
    }

    interface SessionAgg {
      sessionId: string;
      scores: number[];
      matchedTurns: number;
      minSeq: number;
      maxSeq: number;
      bestSeq: number;
      topSnippets: Array<{ seq: number; snippet: string }>;
      matchedTerms: string[];
    }

    const bySession = new Map<string, SessionAgg>();
    for (const r of rows) {
      const posScore = Math.max(0, -Number(r.rank));
      let agg = bySession.get(r.sessionId);
      if (!agg) {
        agg = {
          sessionId: r.sessionId,
          scores: [],
          matchedTurns: 0,
          minSeq: r.seq,
          maxSeq: r.seq,
          bestSeq: r.seq,
          topSnippets: [],
          matchedTerms: [],
        };
        bySession.set(r.sessionId, agg);
      }
      agg.scores.push(posScore);
      agg.matchedTurns++;
      if (r.seq < agg.minSeq) agg.minSeq = r.seq;
      if (r.seq > agg.maxSeq) agg.maxSeq = r.seq;
      if (agg.topSnippets.length < 2 && !agg.topSnippets.some((s) => s.seq === r.seq)) {
        agg.topSnippets.push({ seq: r.seq, snippet: makeSnippet(r.hl, 60, 120) });
      }
    }

    // Exact per-term coverage using SQLite's Porter FTS5 index (capped at 8 terms).
    const termsToCheck = Math.min(ftsTerms.length, 8);
    if (termsToCheck === 1) {
      for (const agg of bySession.values()) {
        agg.matchedTerms.push(terms[0]);
      }
    } else {
      const termSql = opts.activeBranchOnly
        ? `SELECT DISTINCT t.session_id AS sessionId
           FROM turns_fts
           JOIN turns t ON t.rowid = turns_fts.rowid
           WHERE turns_fts MATCH ? AND t.is_on_active_branch = 1`
        : `SELECT DISTINCT t.session_id AS sessionId
           FROM turns_fts
           JOIN turns t ON t.rowid = turns_fts.rowid
           WHERE turns_fts MATCH ?`;
      const termStmt = db.prepare(termSql);
      for (let i = 0; i < termsToCheck; i++) {
        try {
          const hitSessions = termStmt.all(ftsTerms[i]) as Array<{ sessionId: string }>;
          for (const hs of hitSessions) {
            const agg = bySession.get(hs.sessionId);
            if (agg) agg.matchedTerms.push(terms[i]);
          }
        } catch {
          // Ignore individual malformed term
        }
      }
    }

    // Hydrate session metadata for all matched sessions in one query.
    const sessionIds = [...bySession.keys()];
    const placeholders = sessionIds.map(() => "?").join(",");
    const metaRows = db
      .prepare(
        `SELECT id, name, cwd, project, started_at AS startedAt, updated_at AS updatedAt, turns
         FROM sessions WHERE id IN (${placeholders})`,
      )
      .all(...sessionIds) as Array<{
      id: string;
      name: string | null;
      cwd: string | null;
      project: string | null;
      startedAt: string | null;
      updatedAt: string | null;
      turns: number;
    }>;
    const metaById = new Map(metaRows.map((m) => [m.id, m]));

    const candidates: SessionCandidate[] = [];
    for (const agg of bySession.values()) {
      agg.scores.sort((a, b) => b - a);
      const top3Weighted =
        (agg.scores[0] ?? 0) + 0.5 * (agg.scores[1] ?? 0) + 0.25 * (agg.scores[2] ?? 0);
      const coverageRatio = termsToCheck > 0 ? agg.matchedTerms.length / termsToCheck : 1;
      const densityBoost = 0.5 * Math.log2(1 + agg.matchedTurns);
      const score = Number(((1 + 2 * coverageRatio) * top3Weighted + densityBoost).toFixed(3));
      const meta = metaById.get(agg.sessionId);

      let matchSummary = agg.topSnippets
        .map((s) => `[seq ${s.seq}] ${s.snippet.replace(/\s+/g, " ").trim()}`)
        .join(" | ");
      if (matchSummary.length > 400) {
        matchSummary = `${sliceUtf16HeadSafe(matchSummary, 397)}…`;
      }

      candidates.push({
        sessionId: agg.sessionId,
        name: meta?.name ?? null,
        cwd: meta?.cwd ?? null,
        project: meta?.project ?? null,
        startedAt: meta?.startedAt ?? null,
        updatedAt: meta?.updatedAt ?? null,
        totalTurns: Number(meta?.turns ?? agg.matchedTurns),
        score,
        matchedTurns: agg.matchedTurns,
        matchedTerms: agg.matchedTerms,
        seqRange: [agg.minSeq, agg.maxSeq],
        bestSeq: agg.bestSeq,
        matchSummary,
      });
    }

    candidates.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      if (b.matchedTerms.length !== a.matchedTerms.length) {
        return b.matchedTerms.length - a.matchedTerms.length;
      }
      if (b.matchedTurns !== a.matchedTurns) return b.matchedTurns - a.matchedTurns;
      const ua = a.updatedAt ?? "";
      const ub = b.updatedAt ?? "";
      if (ub !== ua) return ub.localeCompare(ua);
      return a.sessionId.localeCompare(b.sessionId);
    });

    return { query, candidates: candidates.slice(0, opts.limit) };
  }

  /**
   * Full-text search returning hits plus query fallback metadata.
   * Tries raw FTS5 syntax first (enabling AND/OR/NOT/"phrase"/prefix*),
   * falls back to literal-token quoting on FTS5 syntax errors, and when
   * turn-level hits are thin/zero (and sessionFallback is enabled), escalates
   * to a session-level BM25 rollup returning ranked sessionCandidates.
   */
  searchDetailed(opts: {
    query: string;
    limit?: number;
    sessionId?: string;
    activeBranchOnly?: boolean;
    sessionFallback?: boolean;
    sessionFallbackMinHits?: number;
    sessionFallbackLimit?: number;
  }): SearchResult {
    this.ensureOpen();
    const rawQuery = opts.query.replace(/\u0000/g, " ").trim();
    if (!rawQuery) {
      return {
        hits: [],
        effectiveQuery: "",
        usedFallback: false,
        fallback: null,
        usedSessionFallback: false,
      };
    }
    const limit = clampFiniteInt(opts.limit, 10, 1, 100);

    const runFts = (ftsQuery: string): SearchHit[] => {
      const args: SQLInputValue[] = [HIGHLIGHT_OPEN, HIGHLIGHT_CLOSE, ftsQuery];
      let sql = `SELECT bm25(turns_fts) AS rank,
                        t.rowid AS rowid, t.session_id AS sessionId, t.entry_id AS entryId,
                        t.seq AS seq, t.ts AS ts, t.type AS type, t.role AS role,
                        t.tool_name AS toolName,
                        t.is_on_active_branch AS isOnActiveBranch,
                        snippet(turns_fts, 0, ?, ?, '…', 48) AS hl
                 FROM turns_fts
                 JOIN turns t ON t.rowid = turns_fts.rowid
                 WHERE turns_fts MATCH ?`;
      if (opts.sessionId) {
        sql += " AND t.session_id = ?";
        args.push(opts.sessionId);
      }
      if (opts.activeBranchOnly) {
        sql += " AND t.is_on_active_branch = 1";
      }
      sql += " ORDER BY rank LIMIT ?";
      args.push(limit);

      const rows = this.db!.prepare(sql).all(...args) as Array<{
        rank: number;
        rowid: number;
        sessionId: string;
        entryId: string | null;
        seq: number;
        ts: string | null;
        type: string;
        role: string | null;
        toolName: string | null;
        isOnActiveBranch: number;
        hl: string;
      }>;

      return rows.map((r) => {
        const active = r.isOnActiveBranch === 1;
        return {
          rank: r.rank,
          sessionId: r.sessionId,
          entryId: r.entryId,
          seq: r.seq,
          ts: r.ts,
          type: r.type,
          role: r.role,
          toolName: r.toolName,
          isOnActiveBranch: active,
          branch: active ? "active" : "abandoned",
          snippet: makeSnippet(r.hl),
        };
      });
    };

    let hits: SearchHit[];
    let effectiveQuery: string;
    let usedFallback = false;

    try {
      hits = runFts(rawQuery);
      effectiveQuery = rawQuery;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/fts5|syntax|malformed|unterminated|no such column|unknown special query/i.test(msg)) {
        usedFallback = true;
        const fallback = buildFallbackFtsQuery(rawQuery);
        if (!fallback) {
          hits = [];
          effectiveQuery = "";
        } else {
          try {
            hits = runFts(fallback);
            effectiveQuery = fallback;
          } catch {
            hits = [];
            effectiveQuery = "";
          }
        }
      } else {
        throw err;
      }
    }

    const sessionFallbackEnabled = opts.sessionFallback ?? this.sessionFallback;
    const minHits = Math.min(
      clampFiniteInt(opts.sessionFallbackMinHits, this.sessionFallbackMinHits, 1, 20),
      limit,
    );
    const sessionLimit = clampFiniteInt(
      opts.sessionFallbackLimit,
      this.sessionFallbackLimit,
      1,
      HARD_MAX_SESSION_FALLBACK_LIMIT,
    );

    if (sessionFallbackEnabled && !opts.sessionId && hits.length < minHits) {
      const rollup = this.searchSessionsFallback(rawQuery, {
        activeBranchOnly: opts.activeBranchOnly,
        limit: sessionLimit,
      });
      return {
        hits,
        effectiveQuery,
        usedFallback,
        fallback: "session-level",
        usedSessionFallback: true,
        sessionFallbackQuery: rollup.query,
        sessionCandidates: rollup.candidates,
      };
    }

    return {
      hits,
      effectiveQuery,
      usedFallback,
      fallback: usedFallback ? "punctuation" : null,
      usedSessionFallback: false,
    };
  }

  /** Convenience wrapper returning just the ranked hits array (Parent A API). */
  search(opts: {
    query: string;
    limit?: number;
    sessionId?: string;
    activeBranchOnly?: boolean;
  }): SearchHit[] {
    return this.searchDetailed(opts).hits;
  }

  /**
   * Verbatim window of turns from the source JSONL, read via stored byte
   * offsets. This is the "show me exactly what was written" escape hatch:
   * text here is NOT scrubbed.
   *
   * Defaults to reading up to 50 turns from seq 1 (covering an entire typical
   * session in one call), while honoring explicit fromSeq/toSeq bounds.
   */
  readWindow(opts: {
    sessionId: string;
    fromSeq?: number;
    toSeq?: number;
    maxLines?: number;
    maxCharsPerLine?: number;
    activeBranchOnly?: boolean;
  }): {
    sessionId: string;
    filePath: string;
    totalTurns: number;
    hasMoreBefore: boolean;
    hasMoreAfter: boolean;
    lines: Array<{
      seq: number;
      entryId: string | null;
      ts: string | null;
      type: string;
      role: string | null;
      isOnActiveBranch: boolean;
      branch: "active" | "abandoned";
      verbatim: string;
      truncated: boolean;
    }>;
  } {
    this.ensureOpen();
    const maxLines = clampFiniteInt(opts.maxLines, DEFAULT_READ_MAX_LINES, 1, 200);
    const maxChars = clampFiniteInt(opts.maxCharsPerLine, 8000, 200, 64000);
    const sess = this.db!
      .prepare("SELECT id, file_path AS filePath, turns FROM sessions WHERE id = ?")
      .get(opts.sessionId) as { id: string; filePath: string; turns: number } | undefined;
    if (!sess) throw new Error(`unknown session id: ${opts.sessionId}`);
    if (!this.isContainedSessionFile(sess.filePath, this.realSessionsRoot())) {
      throw new Error(`refusing to read session file outside sessionsDir: ${sess.filePath}`);
    }
    const from = clampFiniteInt(opts.fromSeq, 0, 0, Number.MAX_SAFE_INTEGER);
    const explicitTo =
      opts.toSeq !== undefined && Number.isFinite(opts.toSeq)
        ? Math.max(from, Math.floor(opts.toSeq))
        : undefined;

    const queryArgs: SQLInputValue[] = [sess.id, from];
    let sql = `SELECT seq, entry_id AS entryId, ts, type, role,
                      is_on_active_branch AS isOnActiveBranch,
                      byte_offset AS byteOffset, byte_len AS byteLen
               FROM turns WHERE session_id = ? AND seq >= ?`;
    if (explicitTo !== undefined) {
      sql += " AND seq <= ?";
      queryArgs.push(explicitTo);
    }
    if (opts.activeBranchOnly) {
      sql += " AND is_on_active_branch = 1";
    }
    sql += " ORDER BY seq LIMIT ?";
    queryArgs.push(maxLines);

    const turnRows = this.db!.prepare(sql).all(...queryArgs) as Array<{
      seq: number;
      entryId: string | null;
      ts: string | null;
      type: string;
      role: string | null;
      isOnActiveBranch: number;
      byteOffset: number;
      byteLen: number;
    }>;

    const boundsSql = opts.activeBranchOnly
      ? "SELECT MIN(seq) AS minSeq, MAX(seq) AS maxSeq FROM turns WHERE session_id = ? AND is_on_active_branch = 1"
      : "SELECT MIN(seq) AS minSeq, MAX(seq) AS maxSeq FROM turns WHERE session_id = ?";
    const bounds = this.db!.prepare(boundsSql).get(sess.id) as
      | { minSeq: number | null; maxSeq: number | null }
      | undefined;

    const fd = fs.openSync(sess.filePath, fs.constants.O_RDONLY | O_NOFOLLOW);
    const MAX_LINE_BYTES = 4 << 20; // 4 MiB per-line read cap
    const lines: Array<{
      seq: number;
      entryId: string | null;
      ts: string | null;
      type: string;
      role: string | null;
      isOnActiveBranch: boolean;
      branch: "active" | "abandoned";
      verbatim: string;
      truncated: boolean;
    }> = [];
    try {
      for (const t of turnRows) {
        const want = Math.min(t.byteLen, MAX_LINE_BYTES);
        const buf = Buffer.allocUnsafe(want);
        const n = fs.readSync(fd, buf, 0, want, t.byteOffset);
        let truncated = t.byteLen > want;
        const rawSlice = buf.subarray(0, Math.max(0, n));
        const safeBuf = truncated ? trimIncompleteUtf8Tail(rawSlice) : rawSlice;
        let text = safeBuf.toString("utf8");
        // Strip trailing LF or CRLF cleanly (FIND-10).
        if (text.endsWith("\n")) text = text.slice(0, -1);
        if (text.endsWith("\r")) text = text.slice(0, -1);
        if (text.length > maxChars) {
          text = `${sliceUtf16HeadSafe(text, maxChars)}…`;
          truncated = true;
        }
        const active = t.isOnActiveBranch === 1;
        lines.push({
          seq: t.seq,
          entryId: t.entryId,
          ts: t.ts,
          type: t.type,
          role: t.role,
          isOnActiveBranch: active,
          branch: active ? "active" : "abandoned",
          verbatim: text,
          truncated,
        });
      }
    } finally {
      fs.closeSync(fd);
    }

    const hasMoreBefore =
      bounds?.minSeq != null &&
      (lines.length > 0 ? bounds.minSeq < lines[0].seq : bounds.minSeq < from);
    const hasMoreAfter =
      bounds?.maxSeq != null &&
      (lines.length > 0
        ? bounds.maxSeq > lines[lines.length - 1].seq
        : explicitTo !== undefined && bounds.maxSeq > explicitTo);

    return {
      sessionId: sess.id,
      filePath: sess.filePath,
      totalTurns: Number(sess.turns),
      hasMoreBefore,
      hasMoreAfter,
      lines,
    };
  }

  /** Read-only SQL against the index (lexer-validated + hardened readOnly connection + caps). */
  query(
    sql: string,
    maxRows: number = DEFAULT_MAX_ROWS,
    params: ReadonlyArray<SQLInputValue> = [],
  ): QueryResult {
    // Validate even before touching the connection so error messages are ours.
    const verdict = validateReadonlySql(sql);
    if (!verdict.ok) {
      return { ok: false, columns: [], rows: [], truncated: false, error: verdict.reason };
    }
    const db = this.readOnlyDb();
    return runReadonlyQuery(db, sql, maxRows, params);
  }
}

function readWholeFile(filePath: string, size: number): Buffer {
  const fd = fs.openSync(filePath, fs.constants.O_RDONLY | O_NOFOLLOW);
  try {
    const buf = Buffer.allocUnsafe(size);
    let read = 0;
    while (read < size) {
      const n = fs.readSync(fd, buf, read, size - read, read);
      if (n <= 0) break;
      read += n;
    }
    return buf.subarray(0, read);
  } finally {
    fs.closeSync(fd);
  }
}

/** "--Users-x-work--" style slug from the sessions-dir parent name. */
export function projectSlug(filePath: string): string | null {
  const parent = path.basename(path.dirname(filePath));
  return parent && parent !== "." ? parent : null;
}
