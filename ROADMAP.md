# program2prompt Roadmap

This roadmap covers planned work from `v0.5.0` through `v1.0.0`.

> **Status of future versions:** every milestone for `v0.5.0` and later is
> **planned** and subject to change based on real-binary testing, upstream
> `zword` capabilities, and compatibility constraints. Only features
> documented in [`README.md`](README.md) are implemented today.

## Shipped (v0.1.0 – v0.4.0)

- **`v0.1.0`** — Deterministic `zword 0.2.6` extraction → canonical graph →
  budgeted plan → rendered prompt pipeline with fixture-backed CI tests.
- **`v0.2.0`** — Parallel `callees` extraction, deterministic `entry_callback`
  recovery for stripped binaries, import categorization, thunk collapsing in
  prompts, and prompt template v3.
- **`v0.3.0`** — `entry` seed resolution, digest fallback for oversized bodies,
  offline `map-reduce` prompt DAG mode, embedded exact BPE tokenizers
  (`cl100k`/`o200k`), and `check-citations`.
- **`v0.4.0`** — Sink/string/global seeds, directional `slice` expansion,
  focus-category/sink prioritization with exact pruning accounting, canonical
  graph/plan `diff`, offline `pack-reduce`, and prompt template v5.

Current verified baseline: pinned `zword 0.2.6`, prompt template `5`,
x86-64 Linux ELF real-binary testing (including `/usr/bin/grep`), and
byte-identical artifacts across repeated runs.

## v0.5.0 — Pruning & Diff Polish + Multi-Format Validation (**planned**)

- **Reserve budget for focused sink xrefs first.** Allocate compact prompt
  budget for matching `--focus-category` / `--sink` targets *before* expanding
  large digest bodies. For each matched sink target, plan and render **one
  deterministic shortest entry→sink path** over call, `entry_callback`, and
  thunk-collapsed edges. This addresses the real `/usr/bin/grep` finding where
  `main`'s digest crowded out `58/61` matching sink xrefs at `--budget 8000`
  (`3/61` included), while keeping pruning accounting exact and deterministic.
  Alongside each reported path, include **per-sink omitted accounting**: exact
  `omitted_xrefs` (`total_xrefs - included_xrefs` for that sink) and a
  **capped saturating `alternate_dag_paths` count** computed in `O(V + E)` via
  dynamic programming on the existing Tarjan SCC condensation DAG. Explicitly
  label this as a condensation-DAG path count, not exponential enumeration of
  all simple cyclic paths. Sinks with no direct or callback path from
  entrypoints are explicitly flagged as `unreachable_from_entry (xrefs: N)`
  instead of being dropped, helping spot dead code or indirect calls/callbacks.
- **Make `diff --format text` report digest changes in detail.** Enrich
  changed-digest entries such as `~ fn:0x5120: digest -> digest` with what
  changed (for example excerpt line count, token delta, or a deterministic
  digest hash) instead of reporting only `digest -> digest`.
- **Add separate reduce-budget handling.** Introduce planned `--reduce-budget`
  support for `map-reduce` planning and `pack-reduce`, addressing the real
  21-leaf `/usr/bin/grep` case where packed summaries were `11,532 / 8,000`
  tokens, with deterministic accounting and explicit strict-mode failure.
- **Validate additional binary formats and architectures.** Add sanitized
  fixtures and tests for formats supported by pinned `zword` beyond verified
  x86-64 Linux ELF — planned coverage includes ARM64 ELF, Windows PE, and
  Mach-O — documenting only what actually passes. Fixtures must be sanitized,
  synthetic, self-owned, or clearly licensed; do not commit proprietary or
  unlicensed binaries.
- **Integrate static-library signatures when available.** Wire the planned
  `--sig-db` / `libsig` signature-database path into extraction and graph
  classification once signature sets are available in `zword`, recording the
  signature DB hash, license, and provenance in metadata and tagging `library`
  nodes deterministically. Make `--sig-db` strictly user-supplied: do not
  bundle third-party or system-library signature sets (including
  copyleft-derived sets whose redistribution is unclear); ship at most a
  synthetic/self-owned test fixture in the repository. Add parser validation
  and fuzz coverage for user-supplied signature files in this milestone.
  *Verified upstream scoping note (zword 0.2.6):* upstream exposes no global
  `--sig-db` flag; signature sets are built with `libsig-build --output` and
  applied with `libsig-apply --set-file` / listed with `libsig-matches`.
  `program2prompt --sig-db <set-file>` maps to that verified interface.
  `program2prompt` does not parse the set file itself, so parser fuzzing
  remains an upstream zword responsibility; local path-validation and
  malformed-input regression tests cover the adapter surface.

## v0.6.0 — Deeper Program Analysis & Pluggable Backends (**planned**)

- **Inferred indirect-flow edges.** Add deterministic heuristics for indirect
  calls, callbacks, vtables, and global data references. These edges must be
  explicitly marked as inferred and never conflated with direct `call`
  instructions in schemas, prompts, exports, or diffs; carry machine-readable
  `inferred` provenance and keep inferred edges separate from verified
  direct-call facts and counts.
- **Clean extractor backend seam.** Formalize a backend abstraction alongside
  `ZwordCliExtractor` so alternative extractors/decompilers can emit the
  normalized model with declared capabilities and provenance. Third-party
  backends must be optional, pinned, offline, license-reviewed, and free of
  implicit network or telemetry; treat their decompiled output as untrusted
  input.
- **Optional Joern CPG backend adapter.** Explore an optional, user-installed,
  pinned, offline adapter that feeds `zword decompile --emit-c` output into
  Joern AST/CFG/PDG analysis for richer slicing, while keeping pure `zword` as
  the zero-JVM default backend. Verify Joern and plugin licenses before
  documenting support, and treat emitted C/CPG output as untrusted input.

## v0.7.0 — Output Formats, Custom Templates & CI/CD Integration (**planned**)

- **Alternative prompt formats and templates.** Support deterministic
  structured JSON/XML prompt artifacts alongside Markdown and a planned
  `--template <path>` override whose SHA-256 is still pinned in `plan.json`
  and every rendered prompt header. Escaping and `<untrusted_text>` fencing
  must happen in code before templating; templates may only lay out
  already-escaped blocks and must not omit or alter required fences or include
  raw binary-derived text. Disallow template-driven filesystem
  includes/partials and remote fetches. Pinning the template SHA-256 records
  identity, not safety.
- **CI-friendly machine exports.** Add structured exports (for example SARIF
  or JSONL) for `diff` and `check-citations` so binary patch reviews and
  citation checks can run as automated CI gates.
- **Optional `code2prompt`-compatible staging export.** Add an export layout
  compatible with `code2prompt`-style workflows without changing the core
  deterministic pipeline. Enforce path sanitization, do not follow symlinks,
  and do not write outside the chosen output directory.

## v0.8.0 — Large-Binary Performance (10,000+ Functions) (**planned**)

- **Reproducible benchmark suite.** Track wall time, SQLite size, memory use,
  and planning speed on 1k–10k+ function binaries with checked-in fixture
  generation and recorded baselines.
- **Fast replanning from an existing database.** Support planned `--db` reuse
  so `--budget`, `--seed`, `--direction`, `--mode`, and `--tokenizer` runs can
  replan from an existing extraction without re-running `zword`. Treat reused
  SQLite databases as untrusted input: validate schema/version and provenance,
  open read-only, disable SQLite extensions and attached databases, and enforce
  resource limits.
- **Adopt bulk upstream call-graph APIs when available.** Replace per-function
  `callees` subprocess overhead with bulk `zword` call-graph/xref APIs if
  added upstream, preserving deterministic ordering and byte-identical output.
- **Multi-level hierarchical reduce DAGs.** Allow leaf summaries that
  themselves exceed a single reduce context window to be reduced in
  deterministic hierarchical stages.

## v0.9.0 — Schema Freeze, Fuzzing & Release Candidate (**planned**)

- **Schema freeze and formal schemas.** Publish explicit `schema_version`
  contracts and formal JSON Schemas under `schemas/` for `graph.json`,
  `plan.json`, `diff`, `pack-reduce`, and `check-citations` outputs, validated
  in tests.
- **Offline evaluation harness.** Compare modes, budgets, and tokenizers and
  measure citation precision across real binaries using deterministic offline
  fixtures and recorded model outputs.
- **Security review and fuzz targets.** Add `cargo-fuzz` targets and an
  explicit security review for pseudocode/assumption parsers,
  untrusted-text escaping/fencing, `pack-reduce`, `check-citations`,
  custom-template validation, user-supplied signature-DB parsing, pluggable
  backend inputs, and reused `--db` handling. Start parser validation and
  fuzzing in the milestone that introduces each input surface, not only at
  `v0.9.0`.
- **Cross-platform release CI.** Build and test Linux, macOS, and Windows
  release artifacts with reproducible build checks.

## v1.0.0 — Stable Release (**planned**)

- **Compatibility guarantees.** Adopt semantic versioning with documented
  compatibility guarantees for CLI flags and serialized schemas.
- **Distribution and ecosystem.** Publish prebuilt release binaries, shell
  completions, optional `crates.io` publishing, and real-world case studies
  covering triage, patch diffing, backward sink tracing, and `map-reduce`.
  Release artifacts must be reproducible and accompanied by
  checksums/signatures, SBOM/third-party notices, and provenance. Case studies
  use open-source or clearly permitted targets and must not publish proprietary
  binaries or decompiled output.

## Explicit Non-Goals

- Replacing interactive reverse-engineering GUIs or debuggers.
- Becoming a non-deterministic MCP/agent exploration framework.
- Bundling mandatory cloud LLM SDKs or runtime network dependencies into the
  core compiler.
- Bypassing DRM, license checks, authentication, or access controls, or
  decrypting protected content.
- Bundling third-party or system-library signature datasets.
- Executing analyzed target binaries or adding dynamic instrumentation or
  emulation to the core compiler.

## How to Contribute / Propose Items

Open an issue at
[`https://github.com/jrvrc/program2prompt/issues`](https://github.com/jrvrc/program2prompt/issues)
to propose roadmap items or report real-binary compatibility gaps. Useful
issue reports include the target format/architecture, the pinned `zword`
version, a minimal reproducible sample or sanitized fixture, and any
determinism, token-budget, or security considerations.
