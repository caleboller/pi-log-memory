# Changelog

All notable changes to `pi-log-memory` will be documented in this file.

## [0.3.1] - 2026-12-12

### Documentation
- Added head-to-head benchmark results comparing `pi-log-memory` against `pi-memory@0.4.2` + `@tobilu/qmd@2.9.0` (both curated daily summaries and raw verbatim transcript upper bound, across Qwen4-35B and Gemini 4 Neon) to `README.md` and `docs/WRITE-UP.md` (§5.5). No runtime code changes from `0.3.0`.

## [0.3.0] - 2026-12-11

### Added
- `sessions_list` now supports `cwd` (LIKE-escaped substring filter) and `until` (upper ISO timestamp bound) filters, matching the documented `project/cwd, date range` interface (#4).
- Inode tracking (`files.ino`, schema version `4` — auto-rebuilds transparently from v3) so atomically replaced session files trigger a clean rebuild even when the replacement is larger (#2).
- `tsconfig.json` for zero-dependency TypeScript editor & `tsc --noEmit` support (#6).

### Fixed
- **FTS5 external-content deletion & stats:** Switched `deleteSessionRowsInTx` to canonical FTS5 `'delete'` joined against `turns_fts_docsize`, fixing `SQLITE_CORRUPT_VTAB` (`database disk image is malformed`) crashes when deleting or truncating sessions with ≥2 unindexed rows (e.g., `system` messages); fixed `getStats().ftsTurnCount` to count `turns_fts_docsize` (#1).
- **Snippet centering on coding-agent turns:** Replaced `highlight(..., '[', ']')` + `indexOf('[')` with SQLite `snippet()` using unambiguous sentinel markers and UTF-16 surrogate-safe slicing, so matches deep inside `[tool-result ...]`, `[thinking]`, `[compaction-summary]`, and bracket-heavy code turns are centered instead of clipped to offset 0 (#1).
- **Shutdown lifecycle:** Moved `index.reopen()` from `session_shutdown` to `session_start` so in-flight background syncs abort cleanly on shutdown instead of reopening the DB (#1).
- **WAL-safe rebuilds:** `/log-memory rebuild` now resets tables in-place inside `BEGIN IMMEDIATE` on healthy DBs (preserving the file inode for concurrent Pi processes) and only unlinks DB/WAL/SHM files when recovering from corruption (#1).
- **Sync, pagination & truncation edge cases:** Fixed partial-trailing-line fast-path comparison (`st.size === fastRow.size`), switched `sessions_read` to `ORDER BY seq LIMIT ?` with default `from_seq = 0` (fixes pagination across large abandoned-branch gaps and headerless `seq = 0`), added `sessionCandidates` to structured 50 KB JSON truncation with synced `details` counts, guarded NUL bytes in FTS queries, disambiguated duplicate `sessions.id` across copied files, made `sessions.updated_at` monotonic, and reported vanished-mid-sync files as `removed` (#2).
- **Starved multi-term session fallback:** Added starved-session rescue to `searchSessionsFallback()` so single-term spam cannot crowd out multi-term cross-turn sessions while preserving SQLite's exact additive `OR` BM25 primary pass (#4, #7).
- **Headless command output & portable tests/PoCs:** `/log-memory` now prints output to stdout/stderr when `ctx.hasUI` is false; `test/extension-load.test.ts` skips cleanly when Pi is not installed locally; `docs/audit/poc/*.mjs` resolve repo paths via `import.meta.url`; dropped unused `@earendil-works/pi-agent-core` peer dependency (#6).

### Security
- **JSON-escaped `toolCall` secret scrubbing:** Fixed a bypass where quoted secrets inside JSON-serialized `toolCall` arguments (e.g., `write_file` writing `.env` files or nested JSON strings) leaked past the assignment regex; expanded key coverage (`api_token`, `bot_token`, `session_token`, `bearer_token`, `oauth_token`, `private_key`) (#3).
- **SQL read-only guard:** Blocked `printf` and `format` width-padding memory DoS functions in `sessions_query`, and feature-detected `DatabaseSync.setAuthorizer` in `openHardenedReadOnlyDb()` for newer Node builds (#3).

### Performance & Architecture
- Eliminated redundant per-file syscalls and SQL prepares during `syncAll()` via single-pass `discoverDetailed()` + bulk `files` snapshot; moved disk I/O, JSON parsing, and regex scrubbing outside `BEGIN IMMEDIATE`; reused compiled `RegExp` instances in `scrubSecrets()`; excluded metadata-only entries (`usage`, `model_change`, `thinking_level_change`, `context_edit`, empty tool stubs) from FTS5 (#3, #4).
- Modularized `src/indexer.ts` by extracting `src/db.ts`, `src/fts.ts`, and `src/fs-utils.ts` with 100% backwards-compatible re-exports (#6).

### Verified Benchmarks & Tests
- **Tests:** 71 → **81 / 81 passing** (including Pi loader integration test).
- **Stage 1 direct retrieval (LoCoMo, n=70/80):** **0 diffs** across all 6 modes vs. v0.2.0 (`51.4%` Turn R@10, `80.0%` Sess R@10, `0.608` Sess MRR); exact session-fallback parity (`57.1%` Top-1, `77.1%` Top-5, `0.654` MRR).
- **Stage 2 blinded re-verification (n=25):** `78.0%` Qwen4-35B (exact tie; `100%` adversarial grounded refutation) and `90.0%` Gemini 4 Neon (`100%` adversarial grounded refutation, `-13%` tokens, `-9%` avg wall time).
- **Speedups (272 LoCoMo sessions, 6,154 turns):** Cold index build **~20% faster** (`211.9 ms → 169.6 ms`); idle `deltaSync` **2.7× faster** (`9.14 ms → 3.36 ms`).

## [0.2.0] - 2026-12-11

### Added
- Four read-only agent tools over pi's local session JSONL logs (`~/.pi/agent/sessions`):
  - `sessions_list`: enumerate past sessions with metadata, turn counts, branch counts, and project/name/date filters.
  - `sessions_search`: BM25-ranked SQLite FTS5 search with automatic literal-token punctuation fallback and session-level BM25 rollup on thin hits.
  - `sessions_read`: verbatim turn window reads directly from source JSONL files via stored byte offsets.
  - `sessions_query`: strictly read-only SQLite query tool enforced across five defense-in-depth layers.
- `/log-memory` operator command (`status`, `sync`, `rebuild`) with argument completions.
- Incremental byte-offset indexing using Node's built-in `node:sqlite` (zero runtime dependencies).
- Secret scrubbing on indexed text (PEM keys, common provider tokens, JWTs, PGP blocks, credential URLs, assignment-style secrets, BIP-39 patterns) while preserving verbatim `sessions_read`.
- Realpath symlink containment for session discovery and DB paths, plus `0700`/`0600` permission hardening.
- Default index stored at `~/.pi-log-memory/index.sqlite` (overridable via `PI_LOG_MEMORY_DB` / `PI_LOG_MEMORY_DB_PATH`).
