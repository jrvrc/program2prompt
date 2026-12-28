# AGENTS.md — program2prompt

## Goal
Build `program2prompt`: a deterministic pipeline that compiles a binary into a canonical call/xref graph and token-budgeted LLM prompt(s) using `zword`.

**Core invariant:** Every stage up to and including rendered prompt files MUST be strictly deterministic (byte-for-byte identical output for identical inputs and pinned tool versions). Only the final graph-to-text (LLM) step is non-deterministic.

## Repository
- Remote: `https://github.com/jrvrc/program2prompt.git`
- License: Apache-2.0 (aligned with `zword`)
- Language: Rust (edition 2021+, single CLI binary; change here only if explicitly requested)

## Architecture (5 Stages)
1. **Extract** (`src/extract/`): Run `zword` (pinned version + flags + `.zword` store) and normalize results into a single SQLite DB keyed by `(binary_sha256, zword_version, sig_db_sha256)`.
   - Never assume `zword` CLI flags from memory—inspect `zword --help` and subcommand `--help` output first.
   - Capture: functions, imports, exports, entrypoints, strings, callers/callees/xrefs, decompiled bodies (`--emit-c` / text), `complete`/`partial` status, `// assumes:` lines, and `untrusted_text` flags.
2. **Graph & Score** (`src/graph/`): Build a canonical directed graph from SQLite using stable IDs (`fn:0x...`, `imp:...`, `str:0x...`, `glb:0x...`).
   - Tag noise deterministically (`library` via `zword` static-library signature matching when available, plus `thunk`/`stub`/`crt`).
   - Run **Tarjan's SCC** (deterministic—do NOT use randomized community detection) to collapse recursion cycles into a condensation DAG.
   - Compute deterministic structural metrics (in/out degree, distance from entrypoints/exports, string/import ref counts) and relevance scores.
   - Pre-compute and store exact `token_count` per rendered node snippet.
3. **Budgeted Planner** (`src/plan/`): Emit canonical `plan.json` for a given `token_budget` and optional `seeds`:
   - `full`: filtered app graph fits within `token_budget` → 1 prompt with full edge list + all app bodies.
   - `slice`: exceeds budget and `seeds` provided → 1 prompt expanding deterministic priority/BFS frontier from seeds until budget is full; out-of-budget neighbors become 1-line edge stubs.
   - `skeleton`: exceeds budget, no `seeds` → 1 prompt with entrypoints, exports, categorized imports, key strings, high-level call edges, and bodies of top-ranked hub functions.
   - (`map_reduce` DAG mode is **out of scope for v1**—keep the `plan.json` schema extensible for it.)
4. **Renderer** (`src/render/`): Render each plan step deterministically into canonical Markdown prompt(s) using Handlebars.
   - Layout: compact binary metadata header → compact adjacency/edge list → function bodies ordered by `(topological_order, address)`.
   - Deduplicate repeated `zword` header boilerplate while preserving `partial` and `// assumes:` markers.
   - Escape and explicitly fence all binary strings/symbols (`untrusted_text`) to mitigate prompt injection.
5. **Generate** (`src/llm/` — optional / deferred in v1): Only non-deterministic step. Store outputs keyed by `(prompt_sha256, model, params)`. Validate that any cited `fn:0x...` / `str:0x...` IDs exist in the `nodes` table.

## Hard Rules — Determinism
- Always sort nodes, edges, adjacency lists, and serialized arrays by canonical ID / address (`ORDER BY id` in SQL). Never rely on `HashMap`/`HashSet` iteration order (use `BTreeMap`/`BTreeSet` or explicit sorting).
- Strip timestamps, absolute local paths, hostnames, and random IDs from SQLite exports, `plan.json`, and rendered prompts.
- Pin exact versions of `zword`, signature DB (if used), tokenizer, and prompt templates in metadata.

## Hard Rules — Security
- Treat all strings, symbol names, and metadata read from binaries as untrusted input.
- Escape delimiters and wrap `untrusted_text` values inside explicit fences before inserting into prompts.

## Planned CLI Surface (v1)
- `program2prompt extract <binary> --db <path>`
- `program2prompt build <binary> --budget <tokens> [--seed <id>...] --out <dir>`
- `program2prompt inspect --db <path>` (summary counts: total, app, library, thunk, SCCs, estimated tokens)
- `program2prompt check-citations --db <path> --input <text>` (optional later)

## Testing & Verification
- Every change must pass `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test`.
- **Mandatory determinism test:** Run the full `extract → graph → plan → render` pipeline twice on the same fixture binary (and mock/recorded `zword` JSON fixtures for CI) and assert byte-for-byte identical SHA-256 hashes for `graph.json`, `plan.json`, and rendered prompt(s).
- Keep fixture tests working without requiring `zword` in CI by defining a clean `Extractor` trait with a `ZwordCliExtractor` and a `FixtureExtractor`.
- Test untrusted-string fencing with adversarial prompt-injection payloads containing closing delimiter tags.
- Whenever editing `skills/program2prompt/SKILL.md`, keep its YAML frontmatter valid (name matches folder, description <= 1024 chars) and the file concise (< 500 lines).

## Workflow
- Work in small, reviewable commits on the current task only.
- Do not add `map_reduce`, Joern, or LLM API client code in v1 until `full`, `slice`, and `skeleton` pass determinism tests end-to-end.
- Keep `README.md` and `skills/program2prompt/SKILL.md` accurate to implemented flags, modes, schemas, and workflows only—never document unimplemented features as working.
- Whenever CLI flags, modes, output schemas, pruning accounting, or safety rules change, update `skills/program2prompt/SKILL.md` and `README.md` in the same commit and cross-check commands against `program2prompt --help`.
- Whenever `zword` CLI integration or verified upstream behavior changes, update `docs/zword-cli.md` in the same commit.
