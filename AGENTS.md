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
   - `map-reduce`: deterministic leaf prompts plus a packed reduce prompt for oversized graphs (`src/pack_reduce.rs` validates leaf summaries, schemas, citations, and budgets).
4. **Renderer** (`src/render/`): Render each plan step deterministically into canonical Markdown prompt(s) using Handlebars.
   - Layout: compact binary metadata header → compact adjacency/edge list → function bodies ordered by `(topological_order, address)`.
   - Deduplicate repeated `zword` header boilerplate while preserving `partial` and `// assumes:` markers.
   - Escape and explicitly fence all binary strings/symbols (`untrusted_text`) to mitigate prompt injection.
5. **Verify / Generate** (`src/citations.rs`; external LLM inference stays outside the repo): Only the external LLM step is non-deterministic. `check-citations` validates cited canonical IDs (`fn:0x...`, `imp:...`, `str:0x...`, `glb:0x...`) against the SQLite `nodes` table.

## Hard Rules — Determinism
- Always sort nodes, edges, adjacency lists, and serialized arrays by canonical ID / address (`ORDER BY id` in SQL). Never rely on `HashMap`/`HashSet` iteration order (use `BTreeMap`/`BTreeSet` or explicit sorting).
- Strip timestamps, absolute local paths, hostnames, and random IDs from SQLite exports, `plan.json`, and rendered prompts.
- Pin exact versions of `zword`, signature DB (if used), tokenizer, and prompt templates in metadata.

## Hard Rules — Security
- Treat all strings, symbol names, and metadata read from binaries as untrusted input.
- Escape delimiters and wrap `untrusted_text` values inside explicit fences before inserting into prompts.
- Signature databases (`--sig-db`) are strictly user-supplied; never bundle third-party or system-library signature sets, and ship at most a synthetic/self-owned test fixture.

## Implemented CLI Surface (v0.7.0)
- `program2prompt extract <binary> --db <path> [--fixture <json>] [--store <dir>] [--sig-db <set-file>] [--zword <path>] [--jobs <n>] [--tokenizer heuristic|cl100k|o200k]`
- `program2prompt build <binary> --budget <tokens> [--reduce-budget <tokens>] [--seed entry|fn:...|imp:...|str:...|glb:...]... [--mode auto|full|slice|skeleton|map-reduce] [--style code|spec|hybrid|mini|arch] [--keep-unreachable] [--direction forward|backward|both] [--focus-category <cat>]... [--sink <id>]... --out <dir> [--fixture <json>] [--store <dir>] [--sig-db <set-file>] [--zword <path>] [--jobs <n>] [--tokenizer heuristic|cl100k|o200k]`
- `program2prompt inspect --db <path> [--tokenizer heuristic|cl100k|o200k]`
- `program2prompt check-citations --db <path> --input <text>`
- `program2prompt pack-reduce --db <path> --plan <plan.json> --summaries <dir> --out <file> [--allow-missing-citations] [--strict-budget] [--reduce-budget <tokens>]`
- `program2prompt diff <left> <right> [--kind auto|graph|plan|arch] [--format text|json] [--exit-code]`

## Testing & Verification
- Every change must pass `cargo fmt --check`, `cargo clippy --locked -- -D warnings`, `cargo test --locked`, and `cargo build --locked --offline`.
- **Mandatory determinism test:** Run the full `extract → graph → plan → render` pipeline twice on the same fixture binary (and mock/recorded `zword` JSON fixtures for CI) and assert byte-for-byte identical SHA-256 hashes for `graph.json`, `plan.json`, and rendered prompt(s).
- Keep fixture tests working without requiring `zword` in CI by defining a clean `Extractor` trait with a `ZwordCliExtractor` and a `FixtureExtractor`.
- Test untrusted-string fencing with adversarial prompt-injection payloads containing closing delimiter tags.
- Whenever editing `skills/program2prompt/SKILL.md`, keep its YAML frontmatter valid (name matches folder, description <= 1024 chars) and the file concise (< 500 lines).

## Workflow
- Work in small, reviewable commits on the current task only.
- Keep the core compiler deterministic and offline; do not add Joern, network, or LLM API client code to the core. Future milestones follow `ROADMAP.md`.
- Keep `README.md` and `skills/program2prompt/SKILL.md` accurate to implemented flags, modes, schemas, and workflows only—never document unimplemented features as working.
- Whenever CLI flags, modes, output schemas, pruning accounting, or safety rules change, update `skills/program2prompt/SKILL.md` and `README.md` in the same commit and cross-check commands against `program2prompt --help`.
- Whenever `zword` CLI integration or verified upstream behavior changes, update `docs/zword-cli.md` in the same commit.
