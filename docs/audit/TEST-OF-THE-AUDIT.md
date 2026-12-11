# Test of the Audit — Top 3 Things a Maintainer MUST Know Before Publishing

If you only fix three things before publishing `pi-log-memory` to real users, fix these three. Each was empirically reproduced against `/Users/caleboller/work/bakeoff/hybrid/` and directly violates an explicit guarantee in `README.md` / `PLAN.md`.

---

## 1. Your Secret Scrubber Misses the Most Common Real-World Developer Secrets (and Leaves Metadata Unscrubbed)

- **Evidence:** `poc/poc-a-scrub.mjs` (FIND-01, High — **13 of 25** checklist secret types leaked verbatim into `turns` and `turns_fts`).
- **Why this will bite real users immediately:**
  - The assignment regex starts with `\b` (`src/scrub.ts:66`), and in JavaScript `_` is a word character. That means **every `ENV_PREFIX_` secret** (`OPENAI_API_KEY=...`, `DB_PASSWORD=...`, `AWS_SECRET_ACCESS_KEY=...`, `STRIPE_SECRET=...`) completely bypasses redaction.
  - JSON-keyed secrets (`{"password": "...", "api_key": "..."}`) have a closing `"` before `:`, so **every secret inside `toolCall` JSON arguments** (serialized by `JSON.stringify` in `src/parse.ts:99`) bypasses redaction too.
  - Five major token prefixes (`AIza...` Google/Gemini, `sk_live_...` Stripe, `hf_...` Hugging Face, `npm_...` npm, `pypi-...` PyPI), PGP private keys, `Authorization: Bearer <opaque>`, unquoted passwords containing punctuation (`MyP@ssw0rd!`), and BIP-39 mnemonics are completely uncovered.
  - `sessions.name`, `sessions.cwd`, and `sessions.parent_session` are never scrubbed at all, and `truncateContent()` runs *before* `scrubSecrets()` so a PEM key straddling the 256 KB boundary loses `-----BEGIN` and lands raw in the DB.
- **What to do:** Fix `\b` + JSON-key matching in `src/scrub.ts`, add the missing provider prefixes, scrub **before** truncating, and scrub `sessions.name`/`cwd`/`parent_session`.

---

## 2. Two Pi Windows Running Simultaneously Crash Syncs and Silently Corrupt the Shared Index with Duplicate Turns — and Any DB Corruption Bricks `/log-memory rebuild`

- **Evidence:** `poc/poc-e-robustness.mjs` sections E.2 & E.3 (FIND-03 High, FIND-04 High).
- **Why this will bite real users immediately:**
  - Every Pi process shares the same default DB file (`<ext-dir>/data/pi-log-memory.sqlite`).
  - `open()` executes `PRAGMA journal_mode = WAL` *before* `PRAGMA busy_timeout = 2000`, so two concurrent cold-start Pi instances **both crash with `database is locked`** (`0` turns indexed).
  - Even on an already-initialized DB, `syncFileDetailed()` splits `files` lookup, `resetFileState()`, and deferred-`BEGIN` `ingest()` across separate transactions, and `turns` has no `UNIQUE(session_id, seq)` constraint. Two concurrent Pi processes reliably hit `database is locked` errors AND **silently insert duplicate turns** (`660` turns instead of `600`, `60` duplicate rows in `turns` and `turns_fts`).
  - Worse, if the derived DB ever becomes corrupted (or has legacy tables without `index_meta`), `open()` throws uncaught `file is not a database` — bricking all 4 tools **and even `/log-memory rebuild`** (because `rebuild()` calls `ensureOpen()` first).
- **What to do:** Pass `{ timeout: 5000 }` to `DatabaseSync`, wrap per-file sync (`files` check + delete + ingest) in a single `BEGIN IMMEDIATE` transaction with retry, add `UNIQUE(session_id, seq)` to `turns`, and make `open()` / `rebuild()` automatically unlink and recreate a corrupt or schemaless DB.

---

## 3. Unchecked Symlinks Break Filesystem Containment on Both Reads (`sessionsDir`) and Writes/Chmod (`dbPath`)

- **Evidence:** `poc/poc-c-fs-process.mjs` section C.3 (FIND-02, High).
- **Why this matters before publishing:**
  - `discover()`, `syncFileDetailed()`, `readWholeFile()`, and `readWindow()` use `fs.statSync()` and `fs.openSync(..., "r")` with zero symlink or `realpath` containment checks. Any symlinked `.jsonl` file or directory inside `sessionsDir` gets indexed (including arbitrary non-Pi JSONL via `parse.ts`'s `default:` fallback) and exposed **verbatim / unscrubbed** via `sessions_read`.
  - On the DB side, `open()` and `hardenFilePermissions()` follow symlinks on `dbPath` (creating/writing SQLite data to an arbitrary target and `chmod 0600`ing it) and on `path.dirname(dbPath)` (`chmodSync(dir, 0o700)` mutates the target directory's permissions).
- **What to do:** Reject symlinks via `lstatSync()` / `O_NOFOLLOW` (and/or verify `realpathSync()` prefix containment inside `sessionsDir`) on all session reads, and refuse symlinks on `dbPath`, sidecars, and the DB parent directory before opening or calling `chmodSync`.

---

### Bonus Worth Fixing Alongside the Top 3 (Medium)
- **Tighten `sessions_query` Layer 2 + caps (FIND-05, FIND-06, FIND-07):** Block quoted `load_extension` and `pragma_*` table-valued functions in `validateReadonlySql()` (currently only stopped by Layer 1, and `pragma_database_list` leaks the full DB path); guard numeric bounds with `Number.isFinite()` (`maxRows=NaN` bypasses the 500-row cap); and reduce `MAX_OUTPUT_CHARS` from `200,000` chars (which expands to `390–600 KB` UTF-8 and chops JSON in half on truncation) to Pi's `50 KB / 2,000-line` budget with structured JSON truncation.
