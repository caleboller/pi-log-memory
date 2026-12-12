# pi-log-memory: log-search agent memory for pi

*A memory system built on one contrarian idea: don't compress the past — keep it, and let the agent search it. Built, benchmarked, and measured against engineered memory stacks, on local and frontier models.*

**Status:** Technical write-up v1.0. Every number traces to result files in the evaluation pipeline (adapter + matrix harnesses; eval-kit repo forthcoming — internal paths in this draft reference the original build workspace). Open-sourcing plan and conditions: §9.

---

## TL;DR

`pi-log-memory` is a pi extension that gives a coding agent memory by indexing its own immutable session logs into SQLite FTS5 and exposing four read-only tools: `sessions_list`, `sessions_search` (BM25-ranked full-text), `sessions_read` (verbatim windows), and `sessions_query` (strictly read-only SQL). No fact extraction, no vector embeddings, no background summarization — compression is deferred until query time.

Measured on a LoCoMo-derived benchmark (272 pi session files, 5,882 turns, stratified question slices) against a stateless baseline, an engineered memory stack (pi-hermes-memory), another log-search implementation (pi-session-search), and manual curation (AGENTS.md), across a local 35B model and a frontier model:

- **Local model (Qwen4-35B-A3B):** the log-search system finished **#1 on accuracy (78%) and efficiency** (2.36× fewer tokens than the next-best system, 46% faster) — and beat the engineered stack by **34 points** (78% vs 44%).
- **Frontier model (Gemini 4 Neon):** **92%**, overtaking the engineered stack (90%), within 2 points of the other log-search implementation while using 35% fewer tool calls.
- **Manual curation hit a hard ceiling** (+2 points across the model axis) that no amount of model intelligence could break through.
- **The engineered stack's performance swung +46 points between models** — it punishes weak models and rewards strong ones. Log-search tools with good defaults work *well* at 35B, which is the point of running local.

## 1. What the system is

### Architecture: three tiers over an immutable log

| Tier | What | Storage | Cost to reach |
|------|------|---------|---------------|
| **L0 hot cache** | Pinned standing instructions (deferred milestone) | SQLite, injected at session start | zero-hop |
| **L1 index** | FTS5 index over turns + session metadata | SQLite (`node:sqlite`, built into Node 22) | one hop |
| **L2 event log** | pi's own session JSONL files — **never written to** | read-only | lossless |

The index is strictly *derived*: delete it and everything rebuilds from the session logs. pi's session files are the source of truth and are opened read-only, always.

### The four tools

- **`sessions_list`** — enumerate past sessions; filter by project/cwd, date range.
- **`sessions_search`** — BM25-ranked full-text search over every indexed turn (user, assistant, tool results, compaction summaries, session names). On thin hits (<3), a **session-level fallback** escalates to ranked whole-session candidates (v2). Punctuation-heavy queries fall back gracefully instead of erroring.
- **`sessions_read`** — verbatim turn windows, read from the source file via stored byte offsets. *Verbatim is a guarantee*: the index is scrubbed of secrets, but reads return exactly what was written.
- **`sessions_query`** — SQL against the index, **strictly read-only, enforced in depth** (see §3, decision D6).

### What gets indexed — and what doesn't

Indexed: user text, assistant text + tool-call digests, tool results (capped), compaction/branch summaries, session names, custom messages. Skipped: system prompt messages (identical boilerplate across sessions would poison BM25's IDF weights), opaque thinking signatures, base64 images (placeholder markers preserve scent), usage/model-change entries (metadata only).

### Privacy posture

- **100% local.** Zero network calls, no telemetry, no embedders, no remote models.
- **Secret scrubbing ON by default** before anything enters the index: PEM keys, provider tokens (Anthropic/OpenAI/GitHub/AWS/Slack/Google/Stripe/HF/npm/PyPI), JWTs, credential-bearing URLs, assignment-style secrets, and mnemonic-phrase patterns. Typed `[REDACTED:<kind>]` markers keep context readable. (This default was born from a real incident during the project's setup day — a seed phrase pasted into a chat log. The scrubber learned from it.)
- Index directory `0700`, DB files `0600`. Session files opened read-only, never modified.

### Incremental sync

Per-file byte-offset watermarks: only appended bytes are parsed. Trailing partial lines are consumed only if they parse as complete JSON. Truncated/replaced files (inode or size regression) trigger a clean per-session re-index; deleted files are pruned. A stat-based delta pass runs before every tool call (sub-millisecond when nothing changed) — search is never meaningfully stale, with no timers or watchers.

## 2. Why log-search (the thesis, and what we measured)

The design follows *"The bitter lesson for agent memory"* (hatchery.build, Dec 2026): memory systems that compress at write-time must guess future queries, and guesses lose task-relevant information. Agentic search over an immutable event log defers compression until the query exists — and scales as models get better at writing queries.

Our measurements support the thesis, with one important inversion (see §5.3):

1. **Compression loses information — observed directly.** The engineered stack (hermes) extracts facts at write-time and sorts search results by recency. On the same data and questions, it retrieved 28% of gold turns on the local model where raw-log search retrieved 68%. The loss wasn't random noise; it was structural.
2. **Search scales with the model; curation doesn't.** Tool-based systems gained +14 to +46 points moving from local to frontier; static AGENTS.md curation gained +2 and then failed the *identical* questions — a smarter model cannot recover information lossy curation discarded.
3. **Efficiency compounds at the local end.** At equal-or-better accuracy, the log-search system used half the tokens of the competing log-search implementation and the fewest tool calls of anything measured. For local inference — where every hop is wall-clock — that's the difference between usable and not.

## 3. Design decisions (the log, with reasons)

| # | Decision | Alternative rejected | Why / evidence |
|---|----------|---------------------|----------------|
| D1 | Search immutable logs; no write-time compression | Fact extraction, vector stores, background summaries | Source thesis; our hermes comparison (§5.3) shows the failure mode of the alternative |
| D2 | `node:sqlite` (built into Node 22) | `better-sqlite3` (native addon) | Zero runtime deps; avoids Node-ABI breakage that the native-dependency competitor actually hits |
| D3 | Session files strictly read-only; index fully derived | Mutating or augmenting session data | Source files are pi's source of truth; a derived index can be deleted and rebuilt at any time |
| D4 | Scrub the *index*; keep `sessions_read` *verbatim* | Scrub reads too | Reads are explicit, targeted access to the user's own history by an agent the user trusts; scrubbing there corrupts the verbatim guarantee. The index, which search surfaces broadly and automatically, is where accumulation risk lives |
| D5 | Porter unicode61 tokenizer | Default unicode61 | Measured: closed most of the turn-recall gap (R@10 47.1%→51.4%) while *improving* session localization (78.6%→80.0%). Data over aesthetics |
| D6 | Read-only SQL enforced in depth: isolated `readOnly` connection + SQL lexer (string/comment-aware) + `prepare()` with column-count check + row/output caps | Single-layer keyword filter | Empirical discovery during the bake-off: a `readOnly` connection on Node 22.19 *still permits* `ATTACH` and `PRAGMA query_only=OFF`. Both parent implementations under-defended this; the merged guard closes it with five layers and tests for each bypass class |
| D7 | Index all branches; flag active-branch state | Index only the active branch | Abandoned branches contain discoveries, errors, and decisions — dead ends are information. Search annotates results active/abandoned |
| D8 | Skip system messages from FTS | Index everything | Identical prompt boilerplate across sessions would poison BM25 IDF weights; thin metadata rows keep counts honest |
| D9 | Session-level fallback on thin hits (<3), v2 | No fallback; or fallback only on zero hits | Zero-only misses the 1-noisy-hit trap (measured on q044); <3 catches zero-hit phrasing misses and thin spurious matches while leaving rich-hit queries untouched. Fixed its target question; exposed premature convergence (§5.4) |
| D10 | Blinded judging with calibration anchors | Cross-run comparison | Grading v1/v2/v3 in one randomized batch with anchor candidates that reproduce established scores exactly eliminates calibration drift |
| D11 | Sandbox third-party extensions via `PI_CODING_AGENT_DIR` | Running them against the real agent dir | Competing systems default to indexing `~/.pi/agent/sessions` — the operator's *real* history. Benchmark runs must never touch it |
| D12 | Falsifiable acceptance for the merge | "Looks good" review | The hybrid had to beat *both parents* on benchmark recall or be rejected. It did (on session metrics, tied on turn metrics, with a tokenizer win on top) |

## 4. The benchmarks

### Dataset

**LoCoMo** (ACL 2024, snap-research): 10 very long-term conversations with QA annotations and gold evidence spans. We converted them into **272 valid pi v3 session files** (6,426 lines; 5,882 dialog turns) using a purpose-built adapter, validated 272/272 against pi's *real* `SessionManager.open()` + `buildSessionContext()`. An 80-question stratified slice (single-hop, multi-hop, temporal, open-domain, adversarial) carries gold-evidence mappings; 25-question cells (5 per category) run end-to-end.

### Two measurement stages

- **Stage 1 — retrieval (LLM-free):** recall@k, MRR, and evidence-hit rates computed directly from the index. Measures the *implementation*, not the model.
- **Stage 2 — end-to-end:** a headless pi agent (model fixed per cell) answers questions using only the memory system's tools (built-in tools disabled), graded by a **blinded frontier judge** (randomized A–E candidate labels, fixed rubric, calibration anchors). Strict and lenient scoring; adversarial questions scored on grounded refutation (resisting false premises).

### What the benchmarks caught (proof they work)

- A **35× discrepancy** in one parent implementation (tool-mode 1.4% vs direct-mode 47.1% on identical queries) → root-caused to FTS operator double-quoting → fixed and verified in the merge.
- A **LoCoMo annotation error** (q045's gold date label is wrong) → found by our own forensics → reported both ways in every table.
- A **latent clipping bug** (51% of sessions exceeded the default read window) → found during the v2 build.
- **Premature convergence** in v2 (q023/q062/q045) → traced to a single plausible fallback session ending the search → tuning levers specified (§5.4).

A benchmark that only ever produces clean results is a decoration. These are why we trust this one.

## 5. Results

### 5.1 Retrieval quality (Stage 1, answerable slice, n=70)

| Implementation | Turn R@1 | Turn R@10 | Turn MRR | Sess R@10 | Sess MRR | Index build |
|---|---|---|---|---|---|---|
| frontier parent (neon) | 24.3% | **57.1%** | **0.331** | 74.3% | 0.537 | 990ms |
| local parent (qwen4) | 21.4% | 47.1% | 0.285 | 78.6% | 0.588 | 239ms |
| **hybrid-porter (v1/v2)** | **24.3%** | 51.4% | 0.324 | **80.0%** | **0.608** | **231ms** |

The merge won session localization outright, tied the frontier implementation on R@1/MRR, and built indexes 4× faster.

### 5.2 The scaling curve (same system, different brains; 25q)

| Agent model | Turn hit | Sess hit | MRR | Tokens/q |
|---|---|---|---|---|
| Qwen4-35B-A3B (local) | 68% | 88% | 0.322 | 34.1K |
| Gemini 3.5 Flash-Lite (small) | 64% | 68% | 0.349 | — |
| Gemini 4 Neon (frontier) | 88% | 96% | 0.550 | 28.7K |

Search-based memory extracts 20 more points of evidence as model capability rises — the source research's scaling claim, replicated on a real harness. (Non-monotonic wrinkle: the smallest model was worst at session localization; the local 35B showed better search discipline.)

### 5.3 The full grid (overall strict accuracy, blinded judge, n=25)

| Memory system | Qwen4 (local) | Neon (frontier) | Δ |
|---|---|---|---|
| Stateless baseline | 10% | 10% | +0 |
| **pi-log-memory v2 (ours)** | **78%** (#1) | **92%** (#2) | +14 |
| pi-hermes-memory (engineered) | 44% (#4) | 90% (#3) | **+46** |
| pi-session-search (log search) | 72–74% | 94% (#1) | +20 |
| AGENTS.md curation | 68% | 70% (#4) | +2 |

After v2: **#1 on accuracy and efficiency for the local model** (2.36× fewer tokens than the next-best system, 46% faster, zero timeouts); on frontier, within 2 points of the leader (95.8% excluding the corrupted LoCoMo label) while beating the engineered stack and using 35% fewer tool calls.

The hermes swing (+46pp between models) is the grid's biggest finding: engineered stacks with weak retrieval defaults *punish* local models and *reward* frontier query-engineering. Trace evidence: the frontier model used hermes's `project` scoping filter on 64.4% of searches where the local model used it on 4.7%.

### 5.4 The v2 upgrade — and its honest failure mode

Session-level fallback (D9) raised accuracy on **both** models (+6 to +8 points), cut latency 19%, cut tool calls up to 31%, and eliminated timeouts. It also *dropped* intermediate evidence hit rates while accuracy rose — forensics split the drop into benign faster-answers (~half) and a real **premature-convergence** mode: a single plausible fallback session looks conclusive and ends the search. Exactly one end-to-end accuracy regression exists across all 50 model×question pairs (q023, local model). The v2.1 fix is specified, not shipped: return 3–5 candidate sessions with an explicit "matches are partial" note, keep broad turn-search visible alongside fallback hits, bound the read window.

We publish the regression because the project's rule from day one applies to itself: **measure, don't hope.**

### 5.5 Head-to-head vs `pi-memory` (`qmd` semantic/hybrid search)

In a follow-up evaluation (post-v0.3.0), we benchmarked **`pi-memory@0.4.2`** — the most popular pi memory extension — with full **`@tobilu/qmd@2.9.0`** search enabled (`keyword` BM25, `semantic` vector search via `embeddinggemma-300M`, and `deep` hybrid + reranking via `Qwen3-Reranker-0.6B` & `qmd-query-expansion-1.7B`), completely sandboxed (`PI_MEMORY_DIR`, `QMD_CONFIG_DIR`, `XDG_CACHE_HOME`, `INDEX_PATH`, `PI_MEMORY_EXIT_SUMMARY=0`, `PI_MEMORY_QMD_UPDATE=off`, pre-warmed model cache, `timeout=120s`, `100/100` questions succeeded with zero errors).

Because `pi-memory` stores curated markdown (`daily/YYYY-MM-DD.md` + `MEMORY.md`) rather than indexing `~/.pi/agent/sessions/*.jsonl`, we tested **both** configurations to separate storage architecture from search engine:

1. **Native (`pi-memory` daily summaries + `qmd`):** dated `event_summary` bullets in `daily/YYYY-MM-DD.md` + a speaker directory in `MEMORY.md` (same blind curation source as `AGENTS.md`).
2. **Upper bound (`pi-memory` raw logs + `qmd`):** all 272 verbatim session transcripts (5,882 turns) written into `daily/YYYY-MM-DD.md` and embedded with `qmd` (518 vectors).

All 5 cells per model row (`pi-log-memory` v2, `pi-log-memory` 0.3.0, `pi-memory` summaries, `pi-memory` raw, and `AGENTS.md` calibration anchor) were graded together in a single randomized blind batch by `gemini-4-neon`:

| System (Local 35B: Qwen4-35B-A3B) | Strict (n=25) | Valid-24\* | Adv Grounded | Avg Tools | Avg Wall | Tokens | Index Build |
|---|---:|---:|---:|---:|---:|---:|---:|
| **pi-log-memory v2 / 0.3.0** | **80.0%** | **83.3%** | 100% | **3.48–3.96** | **14.5–15.6s** | 721–930K | **170 ms** (0 deps) |
| pi-memory (raw logs + qmd) | **82.0%** | **85.4%** | 100% | 4.88 | 18.3s | **560K** | 6.2s (+3 GGUFs) |
| pi-memory (daily summaries + qmd) | 54.0% | 52.1% | 80% | 8.76 | 25.7s | 824K | 7.2s (+3 GGUFs) |
| AGENTS.md (same summaries, static) | 66.0% | 64.6% | 80% | 0.00 | 4.2s | 394K | static |

| System (Frontier: Gemini 4 Neon) | Strict (n=25) | Valid-24\* | Adv Grounded | Avg Tools | Avg Wall | Tokens | Index Build |
|---|---:|---:|---:|---:|---:|---:|---:|
| **pi-log-memory v2 / 0.3.0** | **90.0–92.0%** | **93.8–95.8%** | 100% | **3.92–4.00** | **13.6–15.0s** | 738–852K | **170 ms** (0 deps) |
| pi-memory (raw logs + qmd) | 80.0% | 83.3% | 100% | 5.28 | 17.3s | **439K** | 6.2s (+3 GGUFs) |
| pi-memory (daily summaries + qmd) | 74.0% | 72.9% | 80% | 8.08 | 23.6s | 542K | 7.2s (+3 GGUFs) |
| AGENTS.md (same summaries, static) | 70.0% | 68.8% | 80% | 0.00 | 7.2s | 397K | static |

*\*`Valid-24` excludes `locomo-q045`, whose gold label in LoCoMo is a known annotation defect derived from `event_summary` (both summary systems scored `1.0` on `q045`, while all three raw-log systems found the true conversation date and scored `0.0`).*

**What this controlled 2×2 proves:**
- **The Bitter Lesson replicates inside a single tool.** Adding vector embeddings, query expansion, and neural reranking over lossy daily summaries still scored `54%` (Qwen4) and `74%` (Neon) — trailing `pi-log-memory` by **26 points** on Qwen4 and **16–18 points** on Neon (and on Qwen4, losing even to static `AGENTS.md` over the identical summaries while spending `8.76` tool calls and `25.7s` per question). Simply replacing summaries with raw transcripts inside `pi-memory` jumped Qwen4 by **+28 points** (`54% → 82%`) and Neon by **+10.4 points** on valid-24 (`72.9% → 83.3%`).
- **Even on identical raw transcripts, search ergonomics beat heavyweight ML stacks at the frontier.** With zero runtime dependencies and ~35× faster indexing (`170 ms` vs `6.2s` + 3 local GGUF models), `pi-log-memory` still beat `pi-memory (raw + qmd)` by **+10–12 points** on Neon (`93.8–95.8%` vs `83.3%` valid-24), with fewer tool calls (`3.9–4.0` vs `5.28`) and lower latency (`13.6–15.0s` vs `17.3s`), driven by session-level fallback and structured SQL/windowed session reads.
- **Honest credit to `pi-memory` + `qmd`:** on Qwen4 with raw transcripts, `pi-memory` matched `pi-log-memory` within 0.5 questions (`82%` vs `80%`), and `qmd`'s compact 4-line search hunks used **22–40% fewer tokens** (`560K` / `439K` vs `721–930K` / `738–852K`) than `pi-log-memory`'s 50-turn verbatim reads. Both models actively used `qmd`'s semantic/deep modes (Qwen4: 97 keyword / 46 semantic / 16 deep on summary, 56 / 26 / 9 on raw; Neon: 127 / 19 on summary, 74 / 11 on raw).

## 6. Limitations (read this part twice)

- **n=25 per end-to-end cell.** Two-question swings move percentages 8 points. The +46pp hermes swing and the +2pp curation ceiling are far outside noise; the 92-vs-94% frontier gap is *not* conclusively significant.
- **One benchmark family.** LoCoMo is conversational recall. DolphinBench-style tool-using tasks and LongMemEval's full battery were not run. Adversarial abstention is our only false-premise probe.
- **The judge is a frontier model.** Blinded, randomized, calibrated — but still a judgment call. Official graders would harden the end-to-end numbers.
- **hermes ran with an empty memory store.** The grid tested its session-search and prompt architecture, not weeks of accumulated background-learned memories. A fairer-to-hermes experiment exists and wasn't run.
- **A known benchmark defect.** LoCoMo's q045 gold label is wrong; all affected numbers are reported both ways.
- **Runtime fragility.** `node:sqlite` is *experimental* in Node 22, and the extension is coupled to pi 1.9.0's session format (v3). Both are documented breakage vectors for any user — including us.
- **One bake-off task.** The local-vs-frontier implementation comparison is a single build task, not a universal capability verdict.

## 7. How this was built (the compressed story)

Two models — a frontier one and a local 35B — received identical requirements-level briefs and independently built the same extension in isolated workspaces. Both delivered working, tested systems with complementary strengths; each independently discovered a real environment quirk (a `readOnly`-connection hole in SQLite; a missing `snippet()` function). A benchmark harness built on LoCoMo caught a 35× bug in one submission. The two were merged against a falsifiable bar (beat both parents or be rejected), a tokenizer experiment was settled by measurement rather than taste, and the result was graded through a two-axis matrix — model capability × memory system — with blinded judging and sandboxed runs. Then the one identified gap got a targeted fix, which won cleanly *and* exposed a new failure mode we're reporting rather than hiding.

The full audit trail — briefs, plans, merge notes, design rejections, harnesses, sandboxes, and every result JSON — lives under `~/work/bakeoff/`.

## 8. The independent security audit

Before publication, the implementation was audited by a **fresh agent instance that had no context on the build** — an auditor who wrote the code is not an auditor. The audit brief demanded empirical reproduction: every finding backed by a running PoC, theorized suspicions quarantined in a separate section, and a "verified safe" register for checklist items that passed.

**Result: 15 reproduced findings — 0 Critical, 4 High, 3 Medium, 5 Low, 3 Info — and a NO-PUBLISH verdict until the Highs were fixed.**

The most instructive finding (FIND-01): the secret scrubber — documented as comprehensive, passing its own unit tests — leaked **13 of 25 common secret types**, including the single most common format in existence. Root cause: the assignment regex began with `\b`, and `_` *is* a word character in JavaScript — so every `ENV_PREFIX_SECRET=` credential (`OPENAI_API_KEY=`, `DB_PASSWORD=`, `AWS_SECRET_ACCESS_KEY=`) bypassed redaction entirely. Other Highs: unconditional symlink-following on both read (session files) and write (DB paths) boundaries; concurrency that silently duplicated index rows under two simultaneous pi processes; and a corruption path that bricked the tools *and* the recovery command itself.

**The lesson, stated plainly:** every codebase's tests encode the author's assumptions; an independent audit encodes the adversary's. The scrubber was tested against the secret formats its author imagined. The auditor tested against the ones attackers use.

**Remediation and verification:** all 4 Highs and 3 Mediums fixed; acceptance was objective — **the auditor's own PoC scripts, re-run against the fixed code**: scrubber leaks 13/25 → **0/25** (with 0 over-matches on innocent content and ReDoS resistance measured at 1.1ms), SQL bypasses **0/49**, symlink probes refused, corruption recovery automatic, zero network/subprocesses/deps. 71/71 unit tests (7 new security-regression tests). Benchmark non-regression proven: retrieval metrics **bit-identical** across all 6 modes (0 diffs vs pre-fix). Three adversarial scrubber variants (mixed-case token prefixes, base64-encoded secrets, secrets split across turns) are documented as **inherent limits of stateless regex scrubbing — WON'T FIX, published in the README** rather than silently ignored.

The audit report, all PoC scripts, and the fix dispositions (`docs/audit/FIXES.md`) ship alongside the code. An audited-and-fixed disclosure is a stronger trust signal than an unaudited clean claim.

## 9. Open-sourcing: the plan and the conditions

**Intent:** publish `pi-log-memory` as an npm package with the `pi-package` keyword (pi package gallery discovery), installable via `pi install npm:pi-log-memory`, plus the evaluation harness as a separate repo so every claim in this document is reproducible.

**Conditions before publication (non-negotiable):**

1. ~~**Security review pass.**~~ **SATISFIED** — independent audit completed (§8): 4 Highs fixed, PoC-verified, residual limits documented honestly.
2. **Honest claims in the README.** §6 ships verbatim into the published docs, alongside the audit's residual-risk disclosures. The n=25 caveats, the benchmark defect, the v2 regression, the regex-scrubber limits, and the experimental-dependency warnings are published, not buried.
3. **Dependency honesty.** `node:sqlite` is experimental on Node 22; the session-format coupling to pi 1.9.0 is documented with a compatibility note.
4. **Maintenance realism.** Best-effort maintenance with versioning discipline, or co-maintainers secured before announcement. An abandoned memory extension that indexes people's histories is a liability, not a feature.

**What we'd publish alongside:** the LoCoMo adapter + validator, the e2e/direct harnesses, the blinded-judge grading pipeline, and the matrix results — the evaluation kit is as valuable as the extension, and it's what lets anyone verify (or falsify) every number above.