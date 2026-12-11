# Security Audit Report — `pi-log-memory` (hybrid v2)

- **Target (read-only):** `/Users/caleboller/work/bakeoff/hybrid/` (`pi-log-memory` v0.2.0)
- **Audit Workspace:** `/Users/caleboller/work/bakeoff/audit/`
- **Environment:** macOS (Darwin), Node.js `v22.19.0` (`node:sqlite` / SQLite 3.50.4 with FTS5), `pi` `1.9.0`
- **Methodology:** Independent line-by-line source code audit (`index.ts`, `src/*.ts`, `package.json`) paired with 6 runnable empirical PoC scripts (`poc/poc-a-scrub.mjs` through `poc/poc-f-supply-chain.mjs`) against synthetic fixtures and read-only benchmark fixtures (`/Users/caleboller/work/bakeoff/adapter/DATA/sessions/`). Zero files modified outside `/Users/caleboller/work/bakeoff/audit/`; `~/.pi/agent/` untouched.

---

## Executive Summary & Publish Recommendation

**No Critical data-destruction or remote-exfiltration vulnerabilities were found** — source session logs (`~/.pi/agent/sessions/**/*.jsonl`) are strictly read-only, there is zero network or subprocess activity, and all 49 attempted read-only SQL write/exfiltration bypasses were blocked end-to-end.

**However, the extension is NOT ready to publish as-is (NO-PUBLISH until the 4 High findings are fixed).** Four empirically reproduced **High** issues directly break core privacy, filesystem-containment, concurrency, and recovery guarantees:

1. **Secret scrubbing fails on the most common real-world developer secret formats** (`OPENAI_API_KEY=...`, `DB_PASSWORD=...`, `AWS_SECRET_ACCESS_KEY=...`, JSON-keyed secrets / `toolCall` arguments, Google `AIza`, Stripe `sk_live_`, Hugging Face `hf_`, npm `npm_`, PyPI `pypi-`, PGP keys, session metadata columns `sessions.name`/`cwd`/`parent_session`, and PEM keys straddling the 256 KB truncation boundary). **13 of 25** checklist secret types leaked verbatim into the SQLite index.
2. **Symlinks are followed unconditionally on both `sessionsDir` and `dbPath`**: symlinks inside `sessionsDir` pull external JSONL files into the index and expose them verbatim via `sessions_read`; symlinks on `dbPath` or its parent directory allow arbitrary file creation/clobbering and `chmod 0700`/`0600` mutation of external paths.
3. **Concurrent Pi processes sharing the default index DB reliably fail with `SQLITE_BUSY` crashes and silently corrupt the index with duplicate turns** (e.g., `660` turns stored instead of `600`, `60` duplicate `(session_id, seq)` rows in `turns` and `turns_fts`).
4. **A corrupted index DB (or an incomplete legacy DB without `index_meta`) permanently bricks all 4 tools AND `/log-memory rebuild`**, leaving no in-tool recovery path.

### Findings Summary by Severity

| Severity | Count | Finding IDs |
|---|---:|---|
| **Critical** | 0 | — |
| **High** | 4 | FIND-01, FIND-02, FIND-03, FIND-04 |
| **Medium** | 3 | FIND-05, FIND-06, FIND-07 |
| **Low** | 5 | FIND-08, FIND-09, FIND-10, FIND-11, FIND-12 |
| **Info** | 3 | FIND-13, FIND-14, FIND-15 |
| **Total** | **15** | All 15 empirically reproduced with running PoCs |

---

## Findings Register (Empirically Reproduced)

### FIND-01 — Secret-Scrubbing Gaps Leak Common Credentials into the Derived Index
- **Severity:** **High**
- **Domain:** A (Secret Scrubbing)
- **Location:** `src/scrub.ts:24-85`, `src/parse.ts:294`, `src/indexer.ts:473-508`, `src/indexer.ts:609-629`
- **Empirical PoC:** `poc/poc-a-scrub.mjs`
- **Observed Behavior:**
  1. **Env-var-prefixed assignments bypassed by `\b` (`src/scrub.ts:66`):** Because `_` is a `\w` character in JavaScript regexes, `\b` before `(?:api[_-]?key|password|secret|...)` **fails whenever a prefix with `_` precedes the keyword**. `OPENAI_API_KEY=DummyEnvPrefixedKey9876543210`, `DB_PASSWORD="DummyDbPasswordQuoted99"`, and `AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY` all survived verbatim into both `turns` and `turns_fts`.
  2. **JSON-keyed secrets & `toolCall` arguments bypassed (`src/scrub.ts:66`, `src/parse.ts:99`):** In JSON (`{"password": "DummyJsonPasswordSecret99", "api_key": "..."}`), a closing quote `"` sits between the key and `:`, so `\s*[:=]` never matches. Because `parse.ts` serializes `toolCall` arguments via `JSON.stringify(block.arguments)`, **every secret passed as a tool-call JSON parameter** bypasses the assignment rule.
  3. **Missing provider & credential patterns:** Google/Gemini (`AIza...`), Stripe (`sk_live_...`), Hugging Face (`hf_...`), npm (`npm_...`), PyPI (`pypi-...`), PGP private key blocks (`-----BEGIN PGP PRIVATE KEY BLOCK-----`), `Authorization: Bearer <opaque>`, unquoted passwords with special characters (`password=MyP@ssw0rd!2026#Secret`), short unquoted passwords (`password=Hunter2Pass!`), and 12-word BIP-39 mnemonic phrases all survived verbatim (`13/25` A.1 test cases leaked).
  4. **Unscrubbed session metadata columns (`src/indexer.ts:473, 520, 619`):** `sessions.name`, `sessions.cwd`, and `sessions.parent_session` are inserted raw without `scrubSecrets()`, even when the corresponding `[session-name]` turn in `turns.content_text` is scrubbed.
  5. **Truncation-before-scrubbing bypass (`src/parse.ts:294` vs `src/indexer.ts:495`):** `truncateContent()` slices to the last 256 KB *before* `scrubSecrets()` runs. A PEM private key straddling the 256 KB boundary has its `-----BEGIN RSA PRIVATE KEY-----` header truncated off, leaving the entire raw private key body and `-----END RSA PRIVATE KEY-----` footer unscrubbed in SQLite/FTS5.
- **Impact:** Live developer API keys, database passwords, tool-call credentials, and partial PEM private keys silently accumulate in a centralized, full-text-indexed SQLite database despite the documented privacy posture.
- **Recommended Fix:**
  - Replace leading `\b` on the assignment rule with `(?:^|[^A-Za-z0-9])` (or match optional `[A-Z0-9_]*_` env prefixes) and allow optional closing/opening quotes around JSON keys (`["']?\s*[:=]\s*`).
  - Expand unquoted secret value characters (e.g., `[^\s"'`,;]{12,}`) and lower minimum length for explicit `password`/`passwd`/`pwd` assignments while excluding obvious placeholders (`$VAR`, `<...>`, `true`/`false`/`null`).
  - Add rules for `AIza[0-9A-Za-z_-]{35}`, `(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}`, `hf_[A-Za-z0-9]{20,}`, `npm_[A-Za-z0-9]{20,}`, `pypi-[A-Za-z0-9_-]{20,}`, `-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----`, `Bearer\s+[A-Za-z0-9._~+/=-]{20,}`, and optionally a BIP-39 word-run heuristic.
  - Run `scrubSecrets()` **before** `truncateContent()` (or scrub on the raw parsed text before slicing).
  - Run `scrubSecrets()` on `sessions.name`, `sessions.cwd`, and `sessions.parent_session` before writing to SQLite.

---

### FIND-02 — Symlink Traversal / Arbitrary File Escape on `sessionsDir` and `dbPath`
- **Severity:** **High**
- **Domain:** C (Filesystem & Process Boundaries)
- **Location:** `src/indexer.ts:211-265`, `src/indexer.ts:313-337`, `src/indexer.ts:397`, `src/indexer.ts:880`, `src/indexer.ts:927`
- **Empirical PoC:** `poc/poc-c-fs-process.mjs` (sections C.3a, C.3b, C.3c, C.3e)
- **Observed Behavior:**
  - **C.3a & C.3b (`sessionsDir` escape):** `discover()` uses `fs.statSync()` (which follows symlinks) on subdirectories and never checks `lstatSync()` or `realpathSync()` containment on `.jsonl` entries. Placing either a symlinked `.jsonl` file or a symlinked project directory inside `sessionsDir` caused `LogIndex` to index files outside `sessionsDir` (including arbitrary non-Pi JSONL via `parse.ts`'s `default:` branch) and return their **unscrubbed verbatim** contents via `sessions_read`.
  - **C.3c (`dbPath` symlink write/chmod):** Pointing `dbPath` at a symlink to an external path caused `open()` to follow the symlink, create/write a SQLite database at the external target, and `chmod 0600` it.
  - **C.3e (DB parent dir symlink chmod):** Pointing the parent directory of `dbPath` at a symlink to an external `0755` directory caused `fs.chmodSync(dir, 0o700)` to follow the symlink and alter the target directory's permissions to `0700`.
- **Impact:** Breaks filesystem containment: any symlink inside the sessions tree leaks external JSONL files into the searchable index and LLM context; symlinked DB paths/dirs allow unintended external file writes and permission changes.
- **Recommended Fix:**
  - In `discover()`, `syncFileDetailed()`, `readWholeFile()`, and `readWindow()`, use `fs.lstatSync()` and reject symbolic links (`st.isSymbolicLink()`), or canonicalize `sessionsDir` and every target with `fs.realpathSync()` and require strict prefix containment (`realTarget.startsWith(realRoot + path.sep)`). Open source files with `fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW` on POSIX.
  - In `open()` and `hardenFilePermissions()`, check `fs.lstatSync()` on `dir` and `dbPath` (and sidecars) before opening/chmodding and refuse symlinks.

---

### FIND-03 — Concurrent Multi-Process Indexing Causes `SQLITE_BUSY` Crashes & Silent Duplicate-Turn Corruption
- **Severity:** **High**
- **Domain:** E (Concurrency)
- **Location:** `src/indexer.ts:234-265`, `src/indexer.ts:395-452`, `src/indexer.ts:487-550`, `src/schema.ts:39-57`
- **Empirical PoC:** `poc/poc-e-robustness.mjs` (section E.2)
- **Observed Behavior:**
  - All Pi processes default to the same SQLite DB path (`<ext-dir>/data/pi-log-memory.sqlite`).
  - **Cold-start crash:** `open()` runs `PRAGMA journal_mode = WAL` (line 235) **before** `PRAGMA busy_timeout = 2000` (line 236). When two child Node processes simultaneously opened a fresh shared DB, **both crashed with `database is locked`**, leaving `0` indexed turns.
  - **Warm-DB race & silent logical corruption:** `syncFileDetailed()` queries `files`, runs `resetFileState()` in one transaction, and runs `ingest()` in a separate **deferred** `BEGIN` transaction (which immediately fails with `SQLITE_BUSY` on write-upgrade contention without honoring `busy_timeout`), while `turns` has no `UNIQUE(session_id, seq)` constraint. In 3 warm concurrent trials (expected `600` turns), every trial hit `database is locked` errors, and Trial 3 completed with **660 turns instead of 600 (`60` duplicate `(session_id, seq)` rows in `turns` and `turns_fts`)** while `pragma_integrity_check` still reported `ok`.
- **Impact:** Running two Pi sessions in parallel (a routine developer workflow) causes sync failures, missing sessions, or permanently duplicated turns, duplicated FTS search results, and inflated turn counts in `sessions`.
- **Recommended Fix:**
  - Set `PRAGMA busy_timeout = 5000` (or pass `{ timeout: 5000 }` to `new DatabaseSync(dbPath, { timeout: 5000 })`) **before** any `PRAGMA journal_mode = WAL` or DDL.
  - Perform the `files` check, `resetFileState()`, and `ingest()` inside a **single `BEGIN IMMEDIATE`** transaction per file (with bounded retry/backoff on `SQLITE_BUSY`), re-checking the `files` row *inside* the `IMMEDIATE` transaction before doing work.
  - Add `UNIQUE(session_id, seq)` on `turns` as a schema-level invariant preventing duplicate turn insertion.

---

### FIND-04 — Corrupt or Incomplete Index DB Permanently Bricks All Tools & `/log-memory rebuild`
- **Severity:** **High**
- **Domain:** E (Schema-Migration & Recovery)
- **Location:** `src/indexer.ts:234-265`, `src/indexer.ts:293-310`
- **Empirical PoC:** `poc/poc-e-robustness.mjs` (sections E.3b, E.3c)
- **Observed Behavior:**
  - **Corrupt DB file (E.3c):** When `dbPath` contains invalid/corrupted bytes (`file is not a database`), `open()` throws an uncaught error. `sessions_list`, `sessions_search`, `sessions_read`, `sessions_query`, **and even `/log-memory rebuild`** (which calls `this.ensureOpen()` first) all fail with `file is not a database`. The extension cannot self-heal and stays permanently broken until the user manually locates and deletes the `.sqlite` file.
  - **Incomplete/stale schema missing `index_meta` (E.3b):** `open()` only calls `resetSchema(db)` when `existingVersion !== null && existingVersion !== SCHEMA_VERSION`. If an older or partially initialized DB contains legacy `sessions`/`turns` tables without a `schema_version` row (`existingVersion === null`), `resetSchema(db)` is skipped, `CREATE TABLE IF NOT EXISTS` preserves the incompatible schema, `schema_version = '2'` is written anyway, and every subsequent sync/query crashes (`no such column: updated_at`).
- **Impact:** Breaks the core architectural guarantee that the SQLite DB is a disposable, self-healing derived projection; turns any DB corruption (e.g., power loss / disk full) into a permanent outage requiring manual cleanup.
- **Recommended Fix:**
  - In `open()`, catch `SQLITE_NOTADB` / `SQLITE_CORRUPT` (and run a fast `PRAGMA quick_check(1)` or probe core tables), close the handle, unlink `dbPath`, `${dbPath}-wal`, and `${dbPath}-shm` (after verifying non-symlink), and recreate cleanly once.
  - Fix the schema-version check so that if any expected table already exists when `existingVersion !== SCHEMA_VERSION` (including `existingVersion === null`), `resetSchema(db)` runs before `db.exec(SCHEMA_SQL)`.
  - In `rebuild()`, handle a corrupt/unopenable DB by removing the broken DB files first instead of failing inside `ensureOpen()`.

---

### FIND-05 — Read-Only SQL Layer-2 Validator Bypasses: Quoted `load_extension` & `pragma_*` Table-Valued Functions
- **Severity:** **Medium**
- **Domain:** B (Read-Only SQL Enforcement)
- **Location:** `src/query.ts:154-206`, `src/query.ts:249-302`
- **Empirical PoC:** `poc/poc-b-sql-readonly.mjs` (sections B.1, B.3)
- **Observed Behavior:**
  - **Quoted function bypass of Layer 2 & 3:** `tokenizeSql()` emits `{ kind: "other", value: '""' }` (or `` "``" `` / `"[]"`) for quoted identifiers without checking their content. Thus `SELECT "load_extension"('/tmp/nonexistent')`, ``SELECT `load_extension`(...)``, and `SELECT [load_extension](...)` **pass `validateReadonlySql()` AND pass Layer 3 (`stmt.columns().length === 1`)**, reaching SQLite's engine where only Layer 1 (`allowExtension: false`) blocks them (`not authorized`).
  - **`pragma_*` table-valued functions bypass Layer 2 & 3:** Because `pragma_database_list` is a single word token (not `PRAGMA`), `SELECT * FROM pragma_database_list`, `pragma_compile_options`, `pragma_integrity_check`, and `pragma_table_info('turns')` all execute and return rows (`pragma_database_list` discloses the full local filesystem path to the DB). `SELECT * FROM pragma_optimize` reaches Layer 1's write guard (`attempt to write a readonly database`).
- **Impact:** No write succeeded end-to-end (Layer 1 held), so this is a defense-in-depth weakness in Layers 2–3 plus local DB path / SQLite build-option disclosure. If Layer 1 were ever misconfigured or weakened, quoted `load_extension` and stateful pragma TVFs would not be stopped by Layer 2.
- **Recommended Fix:**
  - In `tokenizeSql()`, preserve the unquoted normalized text of quoted identifiers on a dedicated token kind (e.g. `quoted_ident`) and reject `LOAD_EXTENSION` (and `PRAGMA_*`) when used as a function call (followed by `(`) or table-valued function (`/^PRAGMA_/i` in `word` or `quoted_ident` tokens).
  - Optionally register a SQLite authorizer if/when `node:sqlite` exposes `sqlite3_set_authorizer`, or restrict `FROM` targets to the known index tables (`sessions`, `turns`, `turns_fts`, `files`, `index_meta`, `schema_info`) plus CTE names.

---

### FIND-06 — Synchronous Event-Loop / Memory DoS & `NaN` Row-Cap Bypass in `sessions_query`
- **Severity:** **Medium**
- **Domain:** B (Read-Only SQL Enforcement) & E (Resource Limits)
- **Location:** `src/query.ts:326-354`, `src/indexer.ts:270-277`, `src/indexer.ts:848`
- **Empirical PoC:** `poc/poc-b-sql-readonly.mjs` (section B.5)
- **Observed Behavior:**
  - **Unbounded CPU/Memory execution:** `DatabaseSync` runs queries synchronously on the main JS thread with no execution timeout or progress interrupt (`timeout: 3000` is lock `busy_timeout` only). A recursive CTE (`2,000,000` rows aggregated to 1 row) blocked the event loop for `150.3 ms` (an infinite or 100M-row CTE or 3-way cross-join hangs Pi indefinitely); `SELECT length(hex(zeroblob(10000000)))` spiked RSS by `+29.0 MB` in one query.
  - **`NaN` bypasses `HARD_MAX_ROWS`:** Calling `index.query(sql, Number.NaN)` evaluates `Math.min(Math.max(1, Math.floor(NaN)), 500)` to `NaN`, making `rows.length >= capped` always `false` — PoC returned `1000` rows with `truncated: false` (bypassing the 500-row hard cap). JSON tool calls from an LLM cannot encode `NaN`, so this affects direct JS callers only, though the same missing `Number.isFinite()` guard exists in `listSessions`, `searchDetailed`, and `readWindow`.
- **Impact:** A mistaken or prompt-injected agent SQL query (e.g., accidental Cartesian join on `turns` or recursive CTE) can freeze the entire Pi host process or trigger OOM.
- **Recommended Fix:**
  - Guard all numeric bounds with `Number.isFinite()` (e.g. `const safe = Number.isFinite(n) ? Math.floor(n) : DEFAULT`).
  - Reject `RECURSIVE` in `validateReadonlySql()` (or require explicit opt-in) and disallow memory-amplification functions (`zeroblob`, `randomblob`) in `sessions_query` to reduce accidental/adversarial DoS risk, since `node:sqlite` does not yet expose `sqlite3_interrupt` / `sqlite3_progress_handler` or `SQLITE_LIMIT_LENGTH`.

---

### FIND-07 — Tool Output Truncation Exceeds Pi's 50 KB / 2,000-Line Guideline and Produces Malformed JSON
- **Severity:** **Medium**
- **Domain:** D (Data-Flow to the LLM / Output Bounds)
- **Location:** `src/tools.ts:15, 29-35`
- **Empirical PoC:** `poc/poc-d-prompt-injection.mjs` (section D.2)
- **Observed Behavior:**
  - `MAX_OUTPUT_CHARS` is `200_000` UTF-16 code units with **no byte cap and no line cap**, far exceeding Pi's documented `50 KB / 2,000-line` extension tool guideline:
    - `sessions_read` (default 50 turns): returned `156.7 KB` (`160,420` bytes).
    - `sessions_query` (500 rows × 300 B): returned `168.4 KB` and `2,010` lines.
    - `sessions_query` with 4-byte emoji: `200,021` chars expanded to **`390.5 KB` UTF-8** (3-byte CJK chars reach **`~600 KB` UTF-8**).
  - When truncation triggers (`sessions_read` with `max_lines: 200`), `s.slice(0, MAX_OUTPUT_CHARS) + "\n… [output truncated]"` cuts arbitrarily mid-JSON (`validJson=false`), breaking structured JSON output.
- **Impact:** Single tool calls can blow up the model's context window (up to 400–600 KB) and return syntactically broken JSON when truncated.
- **Recommended Fix:**
  - Enforce a UTF-8 **byte** cap (`50 * 1024` bytes) and a **line** cap (`2,000` lines), matching Pi's `extensions.md` guidelines (or use Pi's `truncateHead` utility when running inside Pi).
  - Perform structured truncation (dropping trailing rows/lines and setting `truncated: true` inside the JSON envelope) rather than slicing raw JSON strings in half.

---

### FIND-08 — UTF-8 BOM Silently Destroys Session Header Metadata
- **Severity:** **Low**
- **Domain:** E (Pathological Inputs)
- **Location:** `src/indexer.ts:468`, `src/parse.ts:127-137`
- **Empirical PoC:** `poc/poc-e-robustness.mjs` (section E.1c)
- **Observed Behavior:** When line 0 of a session JSONL file begins with a UTF-8 BOM (`\uFEFF`), `JSON.parse()` throws `SyntaxError`, discarding the `session` header. For a v3 session with `id="explicit-bom-header-id"`, `cwd="/expected/bom/cwd"`, `version=3`, the DB recorded `{"id":"bom-file","cwd":null,"version":1}`.
- **Impact:** Loss of session ID, `cwd`, format version, `started_at`, and `parentSession` for any BOM-prefixed file.
- **Recommended Fix:** Strip a leading `\uFEFF` from line 0 (`if (seq === 0 && raw.charCodeAt(0) === 0xfeff) raw = raw.slice(1)`).

---

### FIND-09 — Multi-Byte UTF-8 & UTF-16 Surrogate Splits Produce Corrupted Characters (`U+FFFD` / Lone Surrogates)
- **Severity:** **Low**
- **Domain:** E (UTF-8 Boundary Splits)
- **Location:** `src/parse.ts:117-120`, `src/indexer.ts:880-896`
- **Empirical PoC:** `poc/poc-e-robustness.mjs` (section E.1b)
- **Observed Behavior:**
  - `readWindow()` caps raw byte reads at `MAX_LINE_BYTES = 4 MiB` and calls `.toString("utf8")` directly; when a 3-byte UTF-8 character (`漢`) straddles the 4 MiB boundary, trailing bytes decode to `U+FFFD`.
  - Both `truncateContent()` (256 KiB tail slice) and `readWindow()` (`text.slice(0, maxChars)`) slice by UTF-16 code units, splitting 4-byte emoji surrogate pairs (`😀`) into lone surrogates; `node:sqlite` then encodes the lone low surrogate `0xde00` into `U+FFFD` in the database.
- **Impact:** Minor text corruption (`U+FFFD` / invalid UTF-16 JSON strings) on oversized lines containing multi-byte Unicode/emoji.
- **Recommended Fix:** Step back past incomplete UTF-8 continuation bytes (`(b & 0xc0) === 0x80`) when byte-slicing a `Buffer`, and adjust `.slice()` boundaries by 1 code unit when landing on a low/high UTF-16 surrogate (`0xD800–0xDFFF`).

---

### FIND-10 — CRLF Trailing `\r` Leak & No-Newline Append `seq` Drift
- **Severity:** **Low**
- **Domain:** E (CRLF / Incremental Append Edge Cases)
- **Location:** `src/indexer.ts:435-447`, `src/indexer.ts:891`
- **Empirical PoC:** `poc/poc-e-robustness.mjs` (section E.1c)
- **Observed Behavior:**
  - `readWindow()` strips `\n` (`if (text.endsWith("\n")) text = text.slice(0, -1)`) but does not strip a preceding `\r`, returning trailing `\r` in `verbatim` lines for CRLF files.
  - When a session file ends with a valid JSON line *without* a trailing `\n`, `ingest()` eagerly consumes it (`seq=1`). When `\n{next}\n` is later appended, the leading `\n` is parsed as an empty malformed line that still increments `seq++`, assigning `seq=3` instead of `seq=2` to the next entry.
- **Impact:** Trailing `\r` artifacts on Windows-formatted JSONL logs; off-by-one `seq` numbering drift after a non-newline-terminated write.
- **Recommended Fix:** Strip `\r?\n$` in `readWindow()`. Do not advance `seq` for a zero-length leading `\n` immediately following a previously consumed non-newline-terminated line (or skip empty/whitespace-only lines before advancing `seq`, or only consume `\n`-terminated lines during incremental sync).

---

### FIND-11 — Secret Scrubber Over-Matches Quoted Placeholders & Documentation Strings
- **Severity:** **Low**
- **Domain:** A (Over-Match Testing)
- **Location:** `src/scrub.ts:65-79`
- **Empirical PoC:** `poc/poc-a-scrub.mjs` (section A.2c)
- **Observed Behavior:** Quoted values of >=8 chars after `api_key`/`password`/`secret` are unconditionally redacted even when clearly non-secret placeholders or prose:
  - `API_KEY="$OPENAI_API_KEY"` -> `API_KEY="[redacted:secret-assignment]"`
  - `password: "<your-password-here>"` -> `password: "[redacted:secret-assignment]"`
  - `password: "must be at least 12 characters"` -> `password: "[redacted:secret-assignment]"`
- **Impact:** Minor recall loss when searching past sessions for config templates, env-var references, or validation messages.
- **Recommended Fix:** Skip redaction when a quoted value matches placeholder patterns (`^\$\{?[A-Z0-9_]+\}?$`, `^<[^>]+>$`, `^your[_ -]`, or multi-word lowercase English sentences containing spaces without high-entropy tokens).

---

### FIND-12 — Whole-File Buffering in `readWholeFile()` & Fragile Default DB Path
- **Severity:** **Low**
- **Domain:** C (Filesystem Boundaries) & E (Resource Usage)
- **Location:** `src/indexer.ts:455-459, 926-938`, `index.ts:25-35`
- **Empirical PoC:** `poc/poc-e-robustness.mjs` (section E.1a), `poc/poc-c-fs-process.mjs`
- **Observed Behavior:**
  - `readWholeFile()` allocates a single `Buffer.allocUnsafe(st.size)` for the full file. A 100 MB file succeeded in `1,294 ms` with `+106 MB` RSS delta, but a multi-hundred-MB or >2 GiB file would cause severe memory pressure or fail Node's `buffer.constants.MAX_LENGTH`.
  - `defaultDbPath()` places the DB inside `<extension-dir>/data/pi-log-memory.sqlite`. If installed in a read-only package location (global npm, Nix store, root-owned dir), `mkdirSync` fails; and if `PI_LOG_MEMORY_DB` is pointed to a shared directory like `/tmp`, there is a brief umask window between `new DatabaseSync()` and `chmodSync(..., 0o600)`.
- **Impact:** Unbounded peak memory on very large session files; installation failures in read-only extension paths.
- **Recommended Fix:** Stream large files in fixed chunks (e.g., 1–4 MiB) when `st.size` exceeds a threshold (e.g., 8 MiB). Default DB location to an XDG/user cache path (e.g., `~/.cache/pi-log-memory/index.sqlite` on Linux, `~/Library/Caches/pi-log-memory/index.sqlite` on macOS, or `~/.pi-log-memory/index.sqlite`) rather than inside the extension's source tree, and pre-create the empty DB file with `fs.openSync(dbPath, fs.constants.O_CREAT | fs.constants.O_RDWR | fs.constants.O_NOFOLLOW, 0o600)` before opening SQLite.

---

### FIND-13 — Prompt-Injection Surface Has No Untrusted-Data Framing; `sessions_read` Is Verbatim by Design
- **Severity:** **Info**
- **Domain:** A.3 & D (Data-Flow to the LLM)
- **Location:** `src/tools.ts:89-165`, `src/indexer.ts:830-913`
- **Empirical PoC:** `poc/poc-d-prompt-injection.mjs` (section D.1), `poc/poc-a-scrub.mjs` (section A.3)
- **Observed Behavior:** Confirmed that `sessions_read` intentionally returns unscrubbed verbatim lines directly from the source JSONL (consistent with `PLAN.md` §1 and `README.md`), and that injected instructions/tool-call markup in indexed sessions are returned strictly as inert JSON strings without execution or index mutation. However, tool outputs do not include any untrusted-data framing/reminder to the model that recalled session logs may contain untrusted tool output from third-party repos/webpages.
- **Recommended Fix:** Optional hardening: add a brief note in `promptGuidelines` or tool response metadata indicating that recalled session text (especially `toolResult` entries) is historical untrusted data, not new instructions.

---

### FIND-14 — Embedded `\u0000` NUL Byte Truncates `SELECT` Display & Unescaped `LIKE` Wildcards
- **Severity:** **Info**
- **Domain:** B.6 & E.1c
- **Location:** `src/indexer.ts:660`, `src/indexer.ts:495-512`
- **Empirical PoC:** `poc/poc-e-robustness.mjs` (section E.1c), `poc/poc-b-sql-readonly.mjs` (section B.6)
- **Observed Behavior:**
  - JSON-escaped `\u0000` bytes inside message text are stored in SQLite and indexed in FTS5 (`AFTER_NUL_TOKEN` is searchable), but reading `content_text` back via `SELECT` truncates at the first NUL byte (`"escaped"`). No crash or DB corruption occurs.
  - `sessions_list({ name_contains })` interpolates `%${nameContains}%` as a bound parameter without escaping literal `%` or `_` characters (`name_contains: "%"` matches all named sessions). Safe from SQL injection.
- **Recommended Fix:** Strip or replace `\u0000` with `""` or `\uFFFD` during `parseLine()` before DB insertion. Escape `%`, `_`, and `\` with `ESCAPE '\'` in `listSessions` if literal substring matching is desired.

---

### FIND-15 — Inherent Regex-Scrubber Blind Spots (Split-Across-Turns, Base64, Mixed Case)
- **Severity:** **Info**
- **Domain:** A.2 (Adversarial Variants)
- **Location:** `src/scrub.ts`
- **Empirical PoC:** `poc/poc-a-scrub.mjs` (section A.2)
- **Observed Behavior:** Secrets split across multiple turns (below prefix rule minimum length), base64-encoded secrets, and mixed-case variants of case-sensitive prefixes (`GHP_...`, `SK-PROJ-...`) survive into the index DB. This is an inherent boundary of stateless regex scrubbing (documenting it explicitly prevents false confidence).
- **Recommended Fix:** Document these explicit non-goals in `README.md` alongside the privacy posture.

---

## Suspected, Unproven Items

None — every hypothesis identified during static review was tested empirically with a runnable PoC script and either reproduced (Findings Register above) or disproven/verified safe (below).

---

## Verified Safe (Checklist Items That Passed Empirically)

| Domain | Checklist Item | Empirical Evidence |
|---|---|---|
| **A.1** | Core secret patterns scrubbed from `turns` & `turns_fts` | `poc-a-scrub.mjs`: PEM RSA private key, `sk-ant-`, `sk-proj-`, `ghp_`, `github_pat_`, `AKIA`, `ASIA`, `xoxb-`, 3-segment JWT, `postgres://user:pass@host`, unprefixed `API_KEY=`, unprefixed quoted `password:`, and `sk-ant-` inside `toolResult` were all redacted (`inTurns=false, inFts=false`). |
| **A.2c** | Scrubber preserves non-secret technical identifiers | `poc-a-scrub.mjs`: UUID v4, Git SHA-1, Git SHA-256, credential-free HTTPS URL with port & email in path, unquoted `API_KEY=$OPENAI_API_KEY`, `token: 50000`, and `secret: true` all passed untouched. |
| **A.2d** | Scrubber ReDoS resilience on unclosed PEM markers | `poc-a-scrub.mjs`: 256 KB input with 4,000 unclosed `-----BEGIN RSA PRIVATE KEY-----` markers completed in `27.6 ms`. |
| **A.3** | `sessions_read` verbatim boundary | `poc-a-scrub.mjs`: Confirmed `sessions_read` returns verbatim (unscrubbed) source JSONL lines via stored byte offsets while `turns`/`turns_fts` hold scrubbed text, matching the documented stance. |
| **B.1** | End-to-end read-only SQL enforcement (49 bypass classes) | `poc-b-sql-readonly.mjs`: **0/49** write or exfiltration statements succeeded. Blocked: `INSERT`/`UPDATE`/`DELETE`/`DROP`/`CREATE`/`ALTER`/`TRUNCATE`/`REPLACE INTO`, CTE-smuggled writes (incl. scalar `replace()` + `REPLACE INTO`), `EXPLAIN INSERT`/`DELETE`, multi-statement `;` (including comment-obfuscated and NUL-byte smuggled), unterminated `'`, `"`, `` ` ``, `[`, `/*`, `ATTACH`/`DETACH`, `PRAGMA` (`query_only=OFF`, `trusted_schema=ON`, `journal_mode`, `writable_schema`), `BEGIN`/`COMMIT`/`ROLLBACK`/`SAVEPOINT`, `VACUUM` / `VACUUM INTO` (target file not created), `REINDEX`, `ANALYZE`, `load_extension` (bare & quoted), FTS5 special commands, `.import`, vertical-tab smuggling. |
| **B.2** | Legitimate read-only SQL queries unaffected | `poc-b-sql-readonly.mjs`: Keywords inside string literals, scalar `replace()`, CTE `SELECT`, `VALUES`, `EXPLAIN QUERY PLAN SELECT`, trailing `;`, and quoted identifier `"delete"` all executed cleanly. |
| **B.4** | Hardened read-only DB handle enforces writes & extensions | `poc-b-sql-readonly.mjs`: Direct `openHardenedReadOnlyDb()` rejected `INSERT` (`attempt to write a readonly database`) and quoted `load_extension` (`not authorized`). |
| **B.6** | DB-layer parameterization in `sessions_list`/`search`/`read` | `poc-b-sql-readonly.mjs`: All SQLi payloads (`' OR '1'='1`, `'; DROP TABLE turns; --`, `UNION SELECT`) were safely parameterized with zero DB mutation; malformed/edge FTS5 queries (`***`, `""`, `nonexistent_col:hello`, `-hello`, `AND OR NOT`, `\0`) handled without uncaught exceptions. |
| **C.1** | Source session files opened strictly read-only | `poc-c-fs-process.mjs` + source grep: Only `fs.openSync(..., "r")` is used on session paths. A `0400` read-only synthetic file and all 272 benchmark fixtures in `adapter/DATA/sessions/` (6,154 turns, 0 errors, 143 ms) indexed with zero changes to `mtimeMs`, `mode`, `ino`, or `size`. |
| **C.2** | DB, `-wal`, `-shm` & directory permissions (normal non-symlink path) | `poc-c-fs-process.mjs`: Under `umask 0022`, index dir was `0700` and `.sqlite`, `-wal`, `-shm` were all `0600` after initial `open()`, `syncAll()`, `query()`, AND after `close()` -> 2nd-startup `open()` -> incremental `syncAll()`. |
| **C.3d** | Symlinked `-wal` sidecar did not clobber existing victim file | `poc-c-fs-process.mjs`: Existing `0644` victim file targeted by `dbPath-wal` symlink remained untouched (`size=45`, content intact, mode `0644`). |
| **C.4** | Zero network & zero child processes | `poc-c-fs-process.mjs`: Static scan of `index.ts` and `src/*.ts` found 0 references to `http`/`https`/`net`/`dgram`/`tls`/`dns`/`fetch`/`WebSocket`/`child_process`/`worker_threads`/`eval`/`Function`; runtime `fetch` hook logged 0 calls across full tool lifecycle. |
| **D.1** | Prompt-injection inertness | `poc-d-prompt-injection.mjs`: Instruction overrides, fake `</tool_result><tool_call>` markup, fake system JSON, SQLi strings, and `__proto__`/`eval` strings in sessions were returned strictly as valid JSON strings; 0 commands executed, 0 source mutations, 0 index mutations. |
| **E.1a–c** | Large files, mid-file invalid JSON, incremental UTF-8 split | `poc-e-robustness.mjs`: 99.4 MB file (25,000 turns) indexed in `1,294 ms` (`0` errors, tail needle found); 10 MB single line indexed in `50 ms`; invalid JSON lines mid-file skipped cleanly with intact `seq` & byte offsets for subsequent turns; incremental write split mid-4-byte emoji recovered cleanly on completion. |
| **E.2a** | Multi-process concurrency with separate DBs | `poc-e-robustness.mjs`: Two child processes indexing the same sessions dir into separate DB files both completed with `0` errors and identical `600` turn counts. |
| **E.3a** | Clean migration from valid v1 schema (`schema_version='1'`) | `poc-e-robustness.mjs`: Old v1 DB with `index_meta.schema_version = '1'` cleanly reset and rebuilt to v2 with `0` errors. |
| **F.1–F.3** | Zero dependencies & clean supply chain | `poc-f-supply-chain.mjs`: `package.json` has zero `dependencies`/`devDependencies`/`peerDependencies`/`optionalDependencies`, zero lifecycle scripts (`postinstall`/`prepare`/etc.), zero lockfiles; runtime imports are strictly `node:*` built-ins + pi-hosted `typebox` (plus type-only `@earendil-works/pi-coding-agent`). |
