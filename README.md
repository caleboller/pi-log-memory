# pi-log-memory

> [!NOTE]
> Active development has moved to the unified monorepo: **[caleboller/log-memory](https://github.com/caleboller/log-memory)** ([`packages/pi`](https://github.com/caleboller/log-memory/tree/main/packages/pi)), where `pi-log-memory` and `claude-log-memory` share a single zero-dependency core engine. npm publishes for `pi-log-memory` continue from that repository.

**Give your [pi](https://pi.dev) coding agent memory — by searching its own session logs instead of compressing them.**

A zero-dependency pi extension that indexes your agent's immutable session logs into SQLite FTS5 and exposes four read-only tools: full-text search, verbatim windows, and strictly read-only SQL. No fact extraction, no vector embeddings, no background summarization. Compression is deferred until query time, when the query is known.

The design follows [*The bitter lesson for agent memory*](https://hatchery.build/blog/the-bitter-lesson-for-agent-memory): memory systems that compress at write-time must guess future queries, and guesses lose task-relevant information. Search over the raw event log does not.

## Benchmarked, not just built

We measured this system against a stateless baseline, the most popular pi memory extension (`pi-memory` + `qmd` semantic/hybrid search), an engineered memory stack (`pi-hermes-memory`), another log-search implementation (`pi-session-search`), and manual curation (`AGENTS.md`), on a LoCoMo-derived benchmark (272 pi session files, 5,882 turns, stratified question slices, blinded frontier-judge grading), across a local 35B model and a frontier model:

| Memory system | Local 35B (Qwen4) | Frontier (Gemini 4 Neon) |
|---|---|---|
| Stateless | 10% | 10% |
| **pi-log-memory (v2 / 0.3.0)** | **78–80% (most efficient)** | **90–92%** |
| pi-memory (daily summaries + qmd)\* | 54% | 74% |
| pi-memory (raw logs + qmd, upper bound)\* | 82% | 80% |
| pi-hermes-memory (engineered) | 44% | 90% |
| pi-session-search (log search) | 72–74% | 94% |
| AGENTS.md curation | 68% | 70% |

\*`pi-memory@0.4.2` + `qmd@2.9.0` (full BM25, vector embeddings, and reranker enabled in an isolated sandbox) was evaluated in a follow-up blinded batch calibrated against `pi-log-memory` and `AGENTS.md`: natively over curated daily summaries (`54%` / `74%`) and as an upper bound with full verbatim transcripts stuffed into its daily logs (`82%` / `80%`). Keeping raw logs jumped `pi-memory` +28 points on Qwen4; even on raw logs with three local GGUF models, `pi-log-memory` beat it by +10–12 points on Neon (`93.8–95.8%` vs `83.3%` on valid-24) with zero dependencies and ~35× faster indexing (while `pi-memory`'s compact 4-line chunks used fewer tokens).

Full methodology, the scaling curve, the `pi-memory` 2×2 breakdown, the design-decision log, and the honest limits: **[docs/WRITE-UP.md](docs/WRITE-UP.md)**.

## Install

From npm:

```
pi install npm:pi-log-memory
```

From source / local development:

```
pi -e /path/to/this/repo
```

**Requirements:** Node ≥ 22.13 (uses the built-in `node:sqlite` — see [Caveats](#caveats)), pi 1.9.x with session format v3.

## What the agent gets

| Tool | What it does |
|---|---|
| `sessions_list` | Enumerate past sessions; filter by project/cwd, date range |
| `sessions_search` | BM25-ranked full-text search over every indexed turn. On thin hits (<3), automatically escalates to ranked whole-session candidates |
| `sessions_read` | Verbatim turn windows, read from the source files via stored byte offsets |
| `sessions_query` | SQL against the index — **strictly read-only, enforced in depth** |
| `/log-memory` | Operator command: `status`, `sync`, `rebuild` |

## How it works

Three tiers over an immutable log:

- **L2 — the event log:** pi's own session JSONL files. Opened read-only, *never* written to. The source of truth.
- **L1 — the index:** SQLite (built into Node) with an FTS5 virtual table over turns, session metadata, and summaries. Fully derived — delete it and everything rebuilds from the logs. Incremental byte-offset sync; only appended bytes are parsed.
- **L0 — hot cache:** pinned standing instructions (planned; not in 0.3.0).

Indexed: user/assistant text, tool-call digests, tool results (capped), compaction and branch summaries, session names. Skipped: system prompt messages (boilerplate would poison BM25's IDF weights), opaque thinking signatures, base64 images (placeholder markers preserve search scent). All branches are indexed, with active-branch flags; abandoned branches are information, not noise.

## Privacy & security

This extension reads **every session you have ever had**. We took that seriously:

- **100% local.** Zero network calls, zero telemetry, zero subprocesses, zero runtime dependencies. Verified empirically, not just by inspection.
- **Secret scrubbing ON by default.** PEM keys, provider tokens (Anthropic/OpenAI/GitHub/AWS/Slack/Google/Stripe/HuggingFace/npm/PyPI), JWTs, PGP blocks, credential-bearing URLs, assignment-style secrets (including `ENV_PREFIX_API_KEY=` formats), and BIP-39 mnemonic patterns are redacted *before* anything enters the index. Benchmark: 0/25 common secret classes leaked into the index; 0/10 over-matches on innocent content.
- **Verbatim reads are a guarantee.** `sessions_read` returns exactly what was written — the scrubber protects the *index* (which search surfaces broadly and automatically), not your explicit, targeted reads of your own history.
- **Read-only SQL, five layers deep.** Isolated read-only connection + string/comment-aware SQL lexer + prepared-statement column checks + row/output caps + engine-level pragmas. Benchmark: 0/49 write/exfiltration bypasses. (An audit discovered that a `readOnly` connection alone still permits `ATTACH` on Node 22 — the extra layers are why.)
- **Symlink containment.** Session files/dirs are realpath-contained; DB paths refuse symlinks before any open or chmod.
- **Independently audited.** A fresh agent instance with no context on the build audited the code empirically: 15 reproduced findings (0 Critical, 4 High), all Highs fixed and re-verified with the auditor's own PoC scripts, benchmark non-regression proven bit-identical. Full report and runnable PoCs: [docs/audit/](docs/audit/).

### Known scrubber limits (published, not buried)

Stateless regex scrubbing has inherent blind spots, documented and *not* fixed by pretending otherwise: secrets with **mixed-case token prefixes** (e.g. `GHP_...`), **base64-encoded** secrets, and secrets **split across conversation turns**. If your threat model includes those, treat the index accordingly.

## Caveats

- **`node:sqlite` is experimental** in Node 22 (it works, FTS5 included, but it is labeled experimental upstream). Zero-dependency purity has a coupling cost.
- **Coupled to pi's session format v3** (1.9.x). Legacy v1/v2 sessions are handled, but a future format change needs a code change here.
- **Benchmark scale:** end-to-end cells are n=25 questions; two-question swings move percentages 8 points. The large findings (engineered-stack swing, curation ceiling) are far outside noise; close gaps are not. See the write-up's limitations section — read it twice before relying on any number.
- The index is a **derived copy of your history**, stored with `0600` permissions at `~/.pi-log-memory/index.sqlite` (overridable with `PI_LOG_MEMORY_DB`). Treat it with the same care as your session logs.

## Development

```
npm test        # 81 tests: indexer, parse, scrub, SQL guard, fallback, security regressions
```

No build step — pi loads the TypeScript extension directly.

## Project docs

| Doc | What it is |
|---|---|
| [docs/WRITE-UP.md](docs/WRITE-UP.md) | The full technical write-up: architecture, benchmark methodology, results, the 12-decision log, limitations |
| [docs/audit/](docs/audit/) | The independent security audit report + all runnable PoC scripts |
| [docs/audit/FIXES.md](docs/audit/FIXES.md) | Audit remediation: finding-by-finding disposition + PoC verification evidence |

## Provenance

Built through a controlled bake-off pipeline: two AI models (one frontier, one local 35B) independently implemented the system from identical requirements-level briefs; the implementations were merged against falsifiable acceptance criteria; every claim in this README traces to a result file in the [evaluation pipeline](https://github.com/caleboller/pi-log-memory) (eval-kit repo forthcoming). Inspired by the hatchery.build article above; benchmarked on [LoCoMo](https://github.com/snap-research/locomo) (ACL 2024). One of the benchmark's gold labels was found to be wrong during our own forensics — we report it rather than hide it.

## License

MIT — see [LICENSE](LICENSE).