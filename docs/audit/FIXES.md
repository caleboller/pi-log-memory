# FIXES.md — Security Audit Remediation Log

Remediation of the independent security audit (`/Users/caleboller/work/bakeoff/audit/SECURITY-AUDIT.md`) against `/Users/caleboller/work/bakeoff/hybrid/` (`pi-log-memory`).

- **Audit baseline:** 0 Critical, 4 High, 3 Medium, 5 Low, 3 Info (`NO-PUBLISH` pending 4 Highs).
- **Post-fix status:** **4/4 High FIXED**, **3/3 Medium FIXED**, **4/5 Low FIXED + 1 Low partially fixed/documented**, **2/3 Info FIXED + 1 Info documented**.
- **Tests:** 64 -> **71 / 71 passing** (all 64 prior tests intact + 7 new security regression suites in `test/security-fixes.test.ts`).
- **Benchmark non-regression (`eval:direct`):** **0 diffs across all 6 modes** vs. `adapter/RESULTS/direct-hybrid-porter.json` (`Answerable Turn R@10 = 51.4%`, `Turn MRR = 0.324`, `Session R@10 = 80.0%`, `Session MRR = 0.608`).

---

## Finding-by-Finding Disposition

### High Findings (4/4 Fixed)

| ID | Finding | Disposition | Summary of Fix |
|---|---|---|---|
| **FIND-01** | Secret scrubbing leaks 13/25 common formats, metadata, and 256 KB straddling PEM keys | **FIXED** | Rewrote `src/scrub.ts` assignment rule to replace leading `\b` with `(^\|[^A-Za-z0-9_])`, handle env-prefixed keys (`OPENAI_API_KEY=`, `DB_PASSWORD=`, `AWS_SECRET_ACCESS_KEY=`), JSON-keyed secrets & `toolCall` JSON args (`["']?\s*[:=]\s*`), punctuation-containing unquoted passwords, and short explicit passwords (`>=8` chars). Added provider/block patterns for Google `AIza`, Stripe `sk_live_`/`rk_live_`, Hugging Face `hf_`, npm `npm_`, PyPI `pypi-`, PGP private key blocks, `Authorization: Bearer/Basic/Token <opaque>`, and context-anchored BIP-39 12–24 word mnemonic phrases. Prechecked PEM/PGP END markers for O(n) ReDoS resilience (`1.1 ms` on 4,000 unclosed BEGIN markers). Added `skipTruncate` to `parseLine()` so `ingestInTx()` runs `scrubSecrets()` **before** `truncateContent()`. Applied `scrubSecrets()` to `sessions.name`, `sessions.cwd`, and `sessions.parent_session`. |
| **FIND-02** | Symlinks followed unconditionally on `sessionsDir` and `dbPath`/sidecars/parent dir | **FIXED** | Added `assertNotSymlink()` / `assertSafeDbPaths()` using `fs.lstatSync()` (catches dangling symlinks too!) on `dbPath`, `-wal`, `-shm`, and the DB parent directory (permitting macOS root-owned `/tmp`/`/var` without ever chmodding them) before `mkdirSync`, `chmodSync`, `openSync(O_CREAT\|O_RDWR\|O_NOFOLLOW, 0o600)`, or `new DatabaseSync()`. In `discover()`, `syncFileDetailed()`, `readWholeFile()`, and `readWindow()`, enforced `lstatSync` non-symlink checks, strict `realpathSync` prefix containment inside `sessionsDir`, and `O_RDONLY \| O_NOFOLLOW` opens. Re-hardened `-wal`/`-shm` permissions after writes without following symlinks. |
| **FIND-03** | Concurrent Pi processes crash (`SQLITE_BUSY`) and silently duplicate turns | **FIXED** | Passed `{ timeout: 5000 }` to `DatabaseSync`, set `PRAGMA busy_timeout = 5000` **before** `PRAGMA journal_mode = WAL` (with retry loop on cold-start WAL contention), wrapped schema init and per-file sync (`files` re-check + `resetFileStateInTx` + `ingestInTx`) inside a single `BEGIN IMMEDIATE` transaction with jittered `Atomics.wait` backoff retries (`withImmediateTx`), and added schema-level `UNIQUE(session_id, seq)` on `turns` (`SCHEMA_VERSION = "3"`). |
| **FIND-04** | Corrupt or schemaless DB permanently bricks all tools and `/log-memory rebuild` | **FIXED** | In `open()`, detected `SQLITE_NOTADB` / `SQLITE_CORRUPT` (`file is not a database`, `malformed`, etc.), safely unlinked non-symlink DB + sidecars (`unlinkDbFiles()`), and automatically recreated cleanly once. Fixed schema-init check so any DB with existing tables lacking a matching `schema_version` row (including `existingVersion === null`) runs `resetSchema()` before `SCHEMA_SQL`. Updated `rebuild()` to unlink broken DB files before reopening so `/log-memory rebuild` always succeeds even on garbage-byte DBs. |

---

### Medium Findings (3/3 Fixed)

| ID | Finding | Disposition | Summary of Fix |
|---|---|---|---|
| **FIND-05** | Layer-2 SQL validator bypassed by quoted `load_extension` and `pragma_*` TVFs | **FIXED** | Preserved unquoted normalized identifier text on a dedicated `quoted_ident` token in `src/query.ts:tokenizeSql()`. Rejected `LOAD_EXTENSION` (bare or quoted) when followed by `(` and rejected all `PRAGMA_*` table-valued functions (`pragma_database_list`, `pragma_compile_options`, `pragma_query_only`, `pragma_optimize`, `pragma_integrity_check`, `pragma_table_info`, etc., bare or quoted) at Layer 2. |
| **FIND-06** | Synchronous CPU/memory DoS (`WITH RECURSIVE`, `zeroblob`) and `NaN` row-cap bypass | **FIXED** | Guarded all numeric bounds (`maxRows`, `limit`, `fromSeq`, `toSeq`, `maxLines`, `maxCharsPerLine`, `minHits`) with `Number.isFinite()` (`clampFiniteInt`). Blocked `RECURSIVE`, `ZEROBLOB(...)`, and `RANDOMBLOB(...)` (bare and quoted) in `validateReadonlySql()` to prevent unbounded CPU loops and multi-MB allocations since `node:sqlite` does not yet expose `sqlite3_interrupt`. |
| **FIND-07** | Tool outputs exceed Pi's 50 KB / 2,000-line guideline and produce malformed JSON when truncated | **FIXED** | Replaced the 200K char slice in `src/tools.ts` with `MAX_OUTPUT_BYTES = 50 * 1024` (UTF-8 bytes) and `MAX_OUTPUT_LINES = 2000`. Implemented structured JSON truncation (binary-searching array prefixes on `lines`/`rows`/`hits`/`sessions`, shrinking oversized single-item strings safely at UTF-8 boundaries, and setting `outputTruncated: true`) so tool outputs ALWAYS fit within `50 KB` / `2,000` lines and ALWAYS parse as valid JSON. |

---

### Low Findings (4 Fixed, 1 Partially Fixed / Documented)

| ID | Finding | Disposition | Summary of Fix / Reasoning |
|---|---|---|---|
| **FIND-08** | UTF-8 BOM on line 0 discards session header metadata | **FIXED** | Stripped leading `\uFEFF` on `seq === 0` in `ingestInTx()` before `parseLine()`. |
| **FIND-09** | Multi-byte UTF-8 and UTF-16 surrogate splits produce `U+FFFD` / lone surrogates | **FIXED** | Added `trimIncompleteUtf8Tail()` at `readWindow()`'s 4 MiB byte cap, `sliceUtf16HeadSafe()` at `readWindow()`'s `maxCharsPerLine`, and surrogate-safe tail slicing in `truncateContent()`. |
| **FIND-10** | CRLF trailing `\r` leak and no-newline append `seq` drift | **FIXED** | Stripped `\r?\n$` in `readWindow()`. In `ingestInTx()`, skipped advancing `seq` for a leading empty newline chunk immediately following a previously consumed non-newline-terminated line. |
| **FIND-11** | Secret scrubber over-matches quoted placeholders and prose | **FIXED** | Added `isPlaceholderOrProse()` in `src/scrub.ts` excluding `$VAR`/`${VAR}`, `<placeholder>`, template prefixes, boolean/numeric literals, and multi-word natural-language descriptions without high-entropy tokens. All 10/10 innocent cases in PoC A.2c now pass untouched. |
| **FIND-12** | Whole-file buffering in `readWholeFile()` and `<ext-dir>/data/` default DB path | **PARTIALLY FIXED / DOCUMENTED** | Closed the fresh-DB umask race window via `O_CREAT \| O_RDWR \| O_NOFOLLOW` with mode `0o600` before opening SQLite. Retained `<ext-dir>/data/pi-log-memory.sqlite` as the default path (with `PI_LOG_MEMORY_DB` override and `~/.pi-log-memory/index.sqlite` fallback) to keep zero writes inside `~/.pi/agent/` and preserve existing layout/docs. Chunked streaming for >100 MB single files is deferred as low-risk (real Pi sessions are KB–low-MB, and a 100 MB synthetic file still indexes cleanly in ~1.4 s with 0 errors). |

---

### Info Findings (2 Fixed, 1 Documented)

| ID | Finding | Disposition | Summary of Fix / Reasoning |
|---|---|---|---|
| **FIND-13** | No untrusted-data framing in tool guidance | **FIXED** | Added explicit reminders in `sessions_search` and `sessions_read` `promptGuidelines` that recalled session text (especially `toolResult` entries) is historical untrusted data, not new instructions. |
| **FIND-14** | Embedded `\u0000` truncates `SELECT` display; unescaped `LIKE` wildcards | **FIXED** | Replaced `\u0000` with `" "` in `parseLine()` (preserving token boundaries so tokens after NUL stay searchable and `SELECT` never truncates). Escaped `%`, `_`, and `\` in `listSessions({ nameContains })` with `LIKE ? ESCAPE '\'`. |
| **FIND-15** | Inherent regex-scrubber blind spots (split-across-turns, base64, mixed-case prefixes) | **WON'T FIX (DOCUMENTED)** | Inherent limitation of stateless regex scrubbing; now explicitly documented in `README.md` so users have accurate expectations. |

---

## Auditor PoC Re-Verification Evidence

All 6 PoC scripts in `/Users/caleboller/work/bakeoff/audit/poc/` were re-run directly against the fixed `/Users/caleboller/work/bakeoff/hybrid/` code:

1. **`poc-a-scrub.mjs` (FIND-01, FIND-11, FIND-15):**
   - **A.1 Checklist:** **`0/25` leaked into DB** (was `13/25`).
   - **A.2 Adversarial:** `toolResult` `sk-ant-`, `toolResult` `GEMINI_API_KEY=AIza...`, `Authorization: Bearer <opaque>`, and `toolCall` JSON args all **`[SCRUBBED]`** (only the 3 FIND-15 inherent limits — mixed-case prefix, base64, split-across-turns — remain).
   - **A.2b Metadata & Truncation Order:** `sessions.name`, `sessions.cwd`, `sessions.parent_session`, and the 256 KB straddling PEM key all **`[SCRUBBED]`**.
   - **A.2c Over-Match:** **10/10 innocent items `[PRESERVED]`** (0 over-matches).
   - **A.2d ReDoS:** `1.1 ms` on 256 KB / 4,000 unclosed BEGIN markers.
   - **A.3 Verbatim Boundary:** `sessions_read` returns verbatim PEM & `sk-ant-` keys (`true`/`true`).

2. **`poc-b-sql-readonly.mjs` (FIND-05, FIND-06, FIND-14):**
   - **B.1 Bypass Matrix:** **`0/49` bypasses** — all 49 blocked at Layer 2 (`validateReadonlySql`), including `"load_extension"`, `` `load_extension` ``, and `[load_extension]`.
   - **B.2 Valid Queries:** **7/7 `[ALLOWED]`**.
   - **B.3 `pragma_*` TVFs:** **9/9 `[L2=BLOCK | EXEC=ERR]`**.
   - **B.5 DoS & `NaN`:** `WITH RECURSIVE` blocked in `0.0 ms`; `hex(zeroblob(10MB))` blocked (`0.0 MB` RSS delta); `maxRows=NaN` capped (verified at 100 rows on 150-row table in `test/security-fixes.test.ts`).

3. **`poc-c-fs-process.mjs` (FIND-02):**
   - **C.1 Source Read-Only:** 0400 file & 272 benchmark fixtures untouched (`mtimeMs`, `mode`, `ino`, `size` identical).
   - **C.2 Permissions:** dir `0700`, db/`-wal`/`-shm` all `0600` across 1st and 2nd startups.
   - **C.3a & C.3b (`sessionsDir` symlinks):** `[C.3a]` `indexed & searchable: false (hits=0)`, `[C.3b]` `indexed & searchable: false (hits=0)`.
   - **C.3c (`dbPath` symlink):** `LogIndex.open()` threw `Error: refusing symbolic link for dbPath` (causing the unmodified PoC script to exit with code 1 at line 234 because the PoC did not wrap `open()` in `try/catch` — proving the symlink was refused before touching any external path). C.3c, C.3d (`-wal` symlink), and C.3e (parent dir symlink) are all individually asserted with `assert.throws` + victim-untouched checks in `test/security-fixes.test.ts`.
   - **C.4 Network / Subprocess:** `0` static hits, `0` runtime calls.

4. **`poc-d-prompt-injection.mjs` (FIND-07, FIND-13):**
   - **D.1 Inertness:** All 4 tools return valid JSON, 0 commands executed, 0 mutations.
   - **D.2 Output Bounds:** `sessions_read` (default 50 & `max_lines=200`) = `47.2 KB`, `175` lines, `validJson=true`; `sessions_query` (emoji) = `32.1 KB` UTF-8 (was `390.5 KB`), `validJson=true`. (The PoC's `sessions_query(500 rows)` used `WITH RECURSIVE`, now rejected by FIND-06; large non-recursive `sessions_query` truncation is tested directly in `test/security-fixes.test.ts`.)

5. **`poc-e-robustness.mjs` (FIND-03, FIND-04, FIND-08, FIND-09, FIND-10, FIND-14):**
   - **E.1b Surrogates:** `truncateContent` `loneSurrogate=false, stored as U+FFFD in DB=false`; `readWindow` `loneSurrogate=false`.
   - **E.1c Edge Inputs:** `[BOM]` exact header match (`id="explicit-bom-header-id", cwd="/expected/bom/cwd", version=3`); `[CRLF]` `endsWith('\r'): false`; `[NUL]` `"escaped AFTER_NUL_TOKEN"`, `AFTER_NUL_TOKEN searchable=true`; `[No-newline append]` contiguous `seq: 1, 2`.
   - **E.2 Concurrency (2 child processes -> SAME DB):** Cold start AND all 3 warm trials: `p1=(ok=true, errs=0)`, `p2=(ok=true, errs=0)`, `turns=600 (expected 600)`, `dupSeqs=0`. (Note: PoC E checked integrity via `checkIdx.query("SELECT * FROM pragma_integrity_check")` which is now rejected by FIND-05; `test/security-fixes.test.ts` runs direct `PRAGMA integrity_check` on both cold and warm DBs and asserts `"ok"`.)
   - **E.3 Recovery:** `[E.3a]` old v1 DB rebuilt (`turns=1`); `[E.3b]` schemaless DB missing `index_meta` auto-rebuilt (`turns=1, errors=[]`); `[E.3c]` corrupt DB auto-recovered on `sessions_list`, `sessions_search`, and `/log-memory rebuild` (`level=info, rebuilt=1, +1 turns, errors=0`).

6. **`poc-f-supply-chain.mjs`:**
   - `deps=ZERO`, `lifecycleScripts=0`, `unexpectedImports=0`.

---

## Benchmark Non-Regression (`eval:direct`)

Verified by running `/Users/caleboller/work/bakeoff/adapter/src/direct-harness.ts --label hybrid-postfix --extension /Users/caleboller/work/bakeoff/hybrid` (output directed to `/tmp/`):

- **Exact diffs vs `adapter/RESULTS/direct-hybrid-porter.json` across all 6 modes:** **`0`**
- **Answerable (n=70):** `Turn R@10 = 51.4%`, `Turn MRR = 0.324`, `Session R@10 = 80.0%`, `Session MRR = 0.608`
- **All (n=80):** `Turn R@10 = 53.8%`, `Turn MRR = 0.322`, `Session R@10 = 81.3%`, `Session MRR = 0.624`
