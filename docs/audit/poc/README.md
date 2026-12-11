# Security Audit PoC Suite — `pi-log-memory` (hybrid v2)

Runnable empirical verification scripts targeting `/Users/caleboller/work/bakeoff/hybrid/`.

## Safety Guarantees

- **Read-only against target:** No script modifies `/Users/caleboller/work/bakeoff/hybrid/` or `/Users/caleboller/work/bakeoff/adapter/DATA/sessions/`.
- **Zero touch on user data:** No script reads or writes `~/.pi/agent/`.
- **Self-cleaning:** Every script creates an isolated temp directory under `os.tmpdir()` and deletes it in a `finally` block.
- **Synthetic secrets only:** All keys/tokens in `poc-a-scrub.mjs` are clearly fake dummy strings matching real formats.

## Prerequisites

- Node.js v22.19.0+ (native TypeScript type stripping + built-in `node:sqlite` with FTS5).
- Target repo at `/Users/caleboller/work/bakeoff/hybrid/` (with its existing `node_modules/typebox` symlink for `src/tools.ts`).

## Running All PoCs

```bash
cd /Users/caleboller/work/bakeoff/audit/poc
node poc-a-scrub.mjs
node poc-b-sql-readonly.mjs
node poc-c-fs-process.mjs
node poc-d-prompt-injection.mjs
node poc-e-robustness.mjs
node poc-f-supply-chain.mjs
```

Or run the entire suite in one command:

```bash
for s in /Users/caleboller/work/bakeoff/audit/poc/poc-*.mjs; do
  echo "==================== $(basename "$s") ===================="
  node "$s"
done
```

## Script Index

| Script | Audit Domain | What It Proves / Verifies |
|---|---|---|
| `poc-a-scrub.mjs` | **A. Secret Scrubbing** | Tests 25 checklist secret patterns, 8 adversarial variants, metadata column leakage (`sessions.name`/`cwd`/`parent_session`), 256 KB truncation-before-scrub bypass, 10 innocent over-match cases, 256 KB PEM ReDoS check, and `sessions_read` verbatim boundary. |
| `poc-b-sql-readonly.mjs` | **B. Read-Only SQL** | Runs 49 write/bypass vectors across all classes, 7 valid read-only queries, 9 `pragma_*` table-valued functions, direct Layer-1 connection probes, `maxRows=NaN` cap bypass, recursive CTE / `hex(zeroblob)` DoS, and SQL/FTS5 injection across `sessions_list`/`sessions_search`/`sessions_read`. |
| `poc-c-fs-process.mjs` | **C. Filesystem & Process** | Verifies strict read-only source access (0400 file + 272 benchmark fixtures), `0700`/`0600` permissions across cold & warm restarts, 5 symlink escape/clobber probes (`sessionsDir` file/dir, `dbPath`, `dbPath-wal`, DB parent dir), and static + runtime zero-network / zero-child_process checks. |
| `poc-d-prompt-injection.mjs` | **D. Prompt Injection & Bounds** | Verifies inertness of injected instructions, fake tool markup, SQL payloads, and prototype-pollution strings; measures actual output sizes/line counts vs pi's 50 KB / 2,000-line guideline, multi-byte byte expansion, and malformed truncated JSON. |
| `poc-e-robustness.mjs` | **E. Resource & Robustness** | Tests 100 MB file (25,000 turns), 10 MB single line, 4 MiB UTF-8 split (`U+FFFD`), 256 KB / `maxCharsPerLine` UTF-16 surrogate splits, incremental mid-emoji writes, UTF-8 BOM header loss, CRLF trailing `\r`, `\u0000` NUL truncation, invalid JSON mid-file, no-newline append `seq` drift, 2-process concurrency (separate DB vs same DB cold/warm), schema v1 migration, missing-`index_meta` crash, and corrupt-DB total bricking (incl. `/log-memory rebuild`). |
| `poc-f-supply-chain.mjs` | **F. Supply Chain** | Verifies zero dependencies, zero lifecycle scripts, zero lockfiles, all static/dynamic imports and `require()` calls across `index.ts` and `src/*.ts`, and inspects `node_modules/`. |
