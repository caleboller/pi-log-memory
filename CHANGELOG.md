# Changelog

All notable changes to `pi-log-memory` will be documented in this file.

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
