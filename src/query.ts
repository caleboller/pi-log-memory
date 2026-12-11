/**
 * query.ts — technically-enforced read-only SQL for sessions_query.
 *
 * Five independent defense layers (see docs/WRITE-UP.md §3, D6):
 *  1. Hardened read-only connection in LogIndex.readOnlyDb():
 *     { readOnly: true, timeout: 5000, allowExtension: false, defensive: true }
 *     + PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA temp_store = MEMORY;
 *     Blocks DML/DDL writes and load_extension() at the SQLite engine level.
 *  2. Lexer-based single-statement validator (validateReadonlySql):
 *     Tokenizes SQL respecting '...', "...", `...`, [...], --, and /* ... * /,
 *     rejects unterminated literals/comments, rejects multi-statement ';',
 *     allows only SELECT / WITH / VALUES / EXPLAIN [QUERY PLAN] (SELECT|WITH|VALUES),
 *     and blocks ATTACH, DETACH, PRAGMA, DML/DDL, LOAD_EXTENSION, and non-function REPLACE.
 *  3. Prepared-statement + column-producing check (runReadonlyQuery):
 *     Uses db.prepare() (never exec()) and verifies stmt.columns().length > 0.
 *     Empirically on Node 22.19 / SQLite 3.50.4, ATTACH and PRAGMA query_only=OFF
 *     return 0 columns, so this blocks them even if validation were bypassed.
 *  4. Input length cap (64 KiB) and streaming row cap via stmt.iterate()
 *     (default 100, hard max 500) with truncated flag.
 *  5. Parameterized bind values (optional positional '?') + safe value sanitization.
 */

import type { DatabaseSync, SQLInputValue } from "node:sqlite";

export const DEFAULT_MAX_ROWS = 100;
export const HARD_MAX_ROWS = 500;
export const MAX_SQL_LENGTH = 64 * 1024;

const ALLOWED_LEADING = new Set(["SELECT", "WITH", "VALUES", "EXPLAIN"]);
const ALLOWED_EXPLAIN_INNER = new Set(["SELECT", "WITH", "VALUES"]);

const FORBIDDEN_KEYWORDS = new Set([
  "INSERT",
  "UPDATE",
  "DELETE",
  "DROP",
  "CREATE",
  "ALTER",
  "TRUNCATE",
  "VACUUM",
  "ATTACH",
  "DETACH",
  "PRAGMA",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
  "SAVEPOINT",
  "RELEASE",
  "REINDEX",
  "ANALYZE",
  "LOAD_EXTENSION",
  "RECURSIVE",
]);

export const FORBIDDEN_FUNCTIONS = new Set([
  "LOAD_EXTENSION",
  "ZEROBLOB",
  "RANDOMBLOB",
  "PRINTF",
  "FORMAT",
]);

interface Token {
  kind: "word" | "quoted_ident" | "semicolon" | "lparen" | "other";
  value: string;
}

/**
 * Mask SQL string literals, quoted identifiers (', ", `, [...]), and comments
 * with spaces. Retained as a public utility and tested directly.
 */
export function maskSqlLiterals(sql: string): string {
  const out = sql.split("");
  let i = 0;
  const n = sql.length;
  const blank = (start: number, end: number) => {
    for (let j = start; j < end; j++) out[j] = " ";
  };
  while (i < n) {
    const c = sql[i];
    const next = sql[i + 1];
    if (c === "'" || c === '"' || c === "`") {
      const quote = c;
      const start = i;
      i++;
      while (i < n) {
        if (sql[i] === quote) {
          if (sql[i + 1] === quote) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      blank(start + 1, i - 1 > start + 1 ? i - 1 : start + 1);
      continue;
    }
    if (c === "[") {
      const start = i;
      i++;
      while (i < n && sql[i] !== "]") i++;
      if (i < n) i++;
      blank(start + 1, i - 1 > start + 1 ? i - 1 : start + 1);
      continue;
    }
    if (c === "-" && next === "-") {
      const start = i;
      while (i < n && sql[i] !== "\n") i++;
      blank(start, i);
      continue;
    }
    if (c === "/" && next === "*") {
      const start = i;
      i += 2;
      while (i < n && !(sql[i] === "*" && sql[i + 1] === "/")) i++;
      i = Math.min(i + 2, n);
      blank(start, i);
      continue;
    }
    i++;
  }
  return out.join("");
}

/**
 * Lex SQL into top-level tokens while skipping comments and ignoring the
 * contents of string literals and quoted identifiers. Rejects unterminated
 * literals, quoted identifiers, and block comments.
 */
function tokenizeSql(sql: string): { tokens: Token[]; error?: string } {
  const tokens: Token[] = [];
  const len = sql.length;
  let i = 0;

  while (i < len) {
    const ch = sql[i];

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f") {
      i += 1;
      continue;
    }

    // Line comment: -- ...
    if (ch === "-" && i + 1 < len && sql[i + 1] === "-") {
      i += 2;
      while (i < len && sql[i] !== "\n") i += 1;
      continue;
    }

    // Block comment: /* ... */
    if (ch === "/" && i + 1 < len && sql[i + 1] === "*") {
      i += 2;
      let closed = false;
      while (i + 1 < len) {
        if (sql[i] === "*" && sql[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        return { tokens, error: "unterminated block comment in SQL query" };
      }
      continue;
    }

    // Single-quoted string literal ('...' with '' escaping)
    if (ch === "'") {
      i += 1;
      let closed = false;
      while (i < len) {
        if (sql[i] === "'") {
          if (i + 1 < len && sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        return { tokens, error: "unterminated string literal in SQL query" };
      }
      tokens.push({ kind: "other", value: "''" });
      continue;
    }

    // Double-quoted identifier ("..." with "" escaping)
    if (ch === '"') {
      i += 1;
      let closed = false;
      let ident = "";
      while (i < len) {
        if (sql[i] === '"') {
          if (i + 1 < len && sql[i + 1] === '"') {
            ident += '"';
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        ident += sql[i];
        i += 1;
      }
      if (!closed) {
        return { tokens, error: "unterminated double-quoted identifier in SQL query" };
      }
      tokens.push({ kind: "quoted_ident", value: ident.toUpperCase() });
      continue;
    }

    // Backtick-quoted identifier (`...` with `` escaping)
    if (ch === "`") {
      i += 1;
      let closed = false;
      let ident = "";
      while (i < len) {
        if (sql[i] === "`") {
          if (i + 1 < len && sql[i + 1] === "`") {
            ident += "`";
            i += 2;
            continue;
          }
          i += 1;
          closed = true;
          break;
        }
        ident += sql[i];
        i += 1;
      }
      if (!closed) {
        return { tokens, error: "unterminated backtick identifier in SQL query" };
      }
      tokens.push({ kind: "quoted_ident", value: ident.toUpperCase() });
      continue;
    }

    // Bracket-quoted identifier ([...])
    if (ch === "[") {
      i += 1;
      let closed = false;
      let ident = "";
      while (i < len) {
        if (sql[i] === "]") {
          i += 1;
          closed = true;
          break;
        }
        ident += sql[i];
        i += 1;
      }
      if (!closed) {
        return { tokens, error: "unterminated bracketed identifier in SQL query" };
      }
      tokens.push({ kind: "quoted_ident", value: ident.toUpperCase() });
      continue;
    }

    if (ch === ";") {
      tokens.push({ kind: "semicolon", value: ";" });
      i += 1;
      continue;
    }

    if (ch === "(") {
      tokens.push({ kind: "lparen", value: "(" });
      i += 1;
      continue;
    }

    // Identifier / keyword
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < len && /[A-Za-z0-9_$]/.test(sql[i])) i += 1;
      tokens.push({ kind: "word", value: sql.slice(start, i).toUpperCase() });
      continue;
    }

    tokens.push({ kind: "other", value: ch });
    i += 1;
  }

  return { tokens };
}

export type SqlVerdict = { ok: true } | { ok: false; reason: string };

/** Validate that `sql` is a single read-only statement. Pure function. */
export function validateReadonlySql(sql: string): SqlVerdict {
  if (typeof sql !== "string" || sql.trim().length === 0) {
    return { ok: false, reason: "empty SQL" };
  }
  if (sql.length > MAX_SQL_LENGTH) {
    return { ok: false, reason: `SQL too long (max ${MAX_SQL_LENGTH} chars)` };
  }

  const { tokens, error } = tokenizeSql(sql);
  if (error) {
    return { ok: false, reason: error };
  }
  if (tokens.length === 0) {
    return { ok: false, reason: "no statement found" };
  }

  // Strip a single optional trailing semicolon; any other semicolon means multi-statement.
  const effective =
    tokens[tokens.length - 1].kind === "semicolon" ? tokens.slice(0, -1) : tokens;
  if (effective.length === 0) {
    return { ok: false, reason: "no statement found" };
  }
  for (const tok of effective) {
    if (tok.kind === "semicolon") {
      return { ok: false, reason: "multiple statements not allowed (one statement per call)" };
    }
  }

  const first = effective[0];
  if (first.kind !== "word" || !ALLOWED_LEADING.has(first.value)) {
    return {
      ok: false,
      reason: `only SELECT / WITH / VALUES / EXPLAIN statements are allowed (got "${first.value}")`,
    };
  }

  // For EXPLAIN [QUERY PLAN], the inner statement must also be read-only.
  if (first.value === "EXPLAIN") {
    let idx = 1;
    if (
      effective[idx]?.kind === "word" &&
      effective[idx].value === "QUERY" &&
      effective[idx + 1]?.kind === "word" &&
      effective[idx + 1].value === "PLAN"
    ) {
      idx += 2;
    }
    const inner = effective[idx];
    if (!inner || inner.kind !== "word" || !ALLOWED_EXPLAIN_INNER.has(inner.value)) {
      return {
        ok: false,
        reason: "EXPLAIN is only allowed for SELECT / WITH / VALUES statements",
      };
    }
  }

  // Reject forbidden keywords, quoted dangerous functions, and pragma_* TVFs.
  for (let i = 0; i < effective.length; i++) {
    const tok = effective[i];
    const nextIsCall = effective[i + 1]?.kind === "lparen";
    if (tok.kind === "word") {
      if (FORBIDDEN_KEYWORDS.has(tok.value)) {
        return { ok: false, reason: `forbidden keyword in statement: ${tok.value}` };
      }
      if (FORBIDDEN_FUNCTIONS.has(tok.value) && nextIsCall) {
        return { ok: false, reason: `forbidden function in statement: ${tok.value}` };
      }
      if (tok.value.startsWith("PRAGMA_")) {
        return { ok: false, reason: `forbidden pragma table-valued function: ${tok.value}` };
      }
      // REPLACE(...) scalar function is allowed; REPLACE INTO / OR REPLACE is forbidden.
      if (tok.value === "REPLACE" && !nextIsCall) {
        return { ok: false, reason: "forbidden keyword in statement: REPLACE" };
      }
    } else if (tok.kind === "quoted_ident") {
      if (FORBIDDEN_FUNCTIONS.has(tok.value) && nextIsCall) {
        return { ok: false, reason: `forbidden quoted function in statement: ${tok.value}` };
      }
      if (tok.value.startsWith("PRAGMA_")) {
        return { ok: false, reason: `forbidden pragma table-valued function: ${tok.value}` };
      }
    }
  }

  return { ok: true };
}

export interface QueryResult {
  ok: boolean;
  columns: string[];
  rows: Record<string, unknown>[];
  truncated: boolean;
  error?: string;
}

function sanitizeCell(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value === "bigint") {
    return value <= Number.MAX_SAFE_INTEGER && value >= Number.MIN_SAFE_INTEGER
      ? Number(value)
      : value.toString();
  }
  if (value instanceof Uint8Array) {
    return `<blob ${value.byteLength} bytes>`;
  }
  return value;
}

/**
 * Run a validated read-only query on a hardened readOnly connection, capped at
 * maxRows. Never uses exec(); verifies stmt.columns().length > 0 before stepping.
 * SQL errors come back as { ok: false, error }.
 */
export function runReadonlyQuery(
  db: DatabaseSync,
  sql: string,
  maxRows: number = DEFAULT_MAX_ROWS,
  params: ReadonlyArray<SQLInputValue> = [],
): QueryResult {
  const verdict = validateReadonlySql(sql);
  if (!verdict.ok) {
    return { ok: false, columns: [], rows: [], truncated: false, error: verdict.reason };
  }
  const safeMax = Number.isFinite(maxRows) ? Math.floor(maxRows) : DEFAULT_MAX_ROWS;
  const capped = Math.min(Math.max(1, safeMax), HARD_MAX_ROWS);
  try {
    const stmt = db.prepare(sql);
    const meta = stmt.columns();
    if (!Array.isArray(meta) || meta.length === 0) {
      return {
        ok: false,
        columns: [],
        rows: [],
        truncated: false,
        error: "statement returns no result columns (rejected by read-only guard)",
      };
    }
    const columns = meta.map((c) => c.name);
    const rows: Record<string, unknown>[] = [];
    let truncated = false;
    // Stream via iterate() and cap, so a runaway query can't balloon memory.
    const it = stmt.iterate(...params);
    for (const rawRow of it) {
      if (rows.length >= capped) {
        truncated = true;
        break;
      }
      const record = rawRow as Record<string, unknown>;
      const plain: Record<string, unknown> = {};
      for (const k of Object.keys(record)) {
        plain[k] = sanitizeCell(record[k]);
      }
      rows.push(plain);
    }
    return { ok: true, columns, rows, truncated };
  } catch (e) {
    return { ok: false, columns: [], rows: [], truncated: false, error: (e as Error).message };
  }
}
