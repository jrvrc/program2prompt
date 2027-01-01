# program2prompt Roadmap

This roadmap covers shipped work through `v0.7.0` and planned work from `v0.8.0` through `v1.0.0`.

> **Status of future versions:** every milestone for `v0.8.0` and later is
> **planned** and subject to change based on real-binary testing, upstream
> `zword` capabilities, and compatibility constraints. Only features
> documented in [`README.md`](README.md) are implemented today.

## Shipped (v0.1.0 – v0.7.0)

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
- **`v0.5.0`** — Per-sink shortest-path budget reservation and pruning
  accounting, detailed digest diff deltas, separate `--reduce-budget`,
  multi-format validation limits, user-supplied `--sig-db` via pinned
  `zword 0.2.6` `libsig-apply`/`libsig-matches`, and prompt template v6.
- **`v0.6.0`** — Deterministic spec lifting (`--style code|spec|hybrid`),
  verified `zword 0.2.6` 256-byte string-truncation recovery from mapped
  read-only ELF64 bytes with explicit `string_provenance`/`truncated` metadata,
  raw-byte scanning for published-standard CRC32/CRC32C/SHA-256/MD5/AES/ChaCha20
  constant indicators (neutral labels; unproven CRC parameterization is not
  claimed), `__getdelim` classification normalization, and prompt
  template v7. Round-trip benchmark on the self-owned `xform` fixture verified
  byte-identical fresh-store artifacts across styles; full `--style code`
  prompts recovered the truncated help literal and CRC-32 constant indicators
  (polynomial / table-prefix bytes in `.rodata`) while remaining compact in
  `spec`/`hybrid` styles.

- **`v0.7.0`** — Deterministic `--style mini` lossless
  minified/aliased code with canonical-ID legend, numbered assume
  deduplication, conservative cast simplification, explicit
  `omitted_unreachable` accounting in `plan.json`, and `--keep-unreachable`;
  `--style spec` upgrade with bounded read-only ELF64 `struct option[]`
  parsing (`provenance: binary_bytes_struct`) and deterministic required C
  header derivation from observed imports; `--style arch` architectural
  triage/security blueprint with canonical `arch.json`, self-owned structural
  role tags, composable capability predicates, static-only negative trust
  boundaries, deterministic 1–2 hop subsystem affinity with reachable
  `core_or_misc` separated from `unreachable_or_indirect`, sanitized Mermaid
  gating, and `diff --kind arch`; prompt template v8. Verified byte-identical
  fresh-store artifacts, `check-citations` (`rc=0`, `missing=0`), and
  style-size comparisons on `/usr/bin/grep` and `binary_A_stripped`; `mini`
  chosen as the reconstruction Pareto winner and `arch` as the upgraded triage
  blueprint from the verified prototype benchmark.

Current verified baseline: pinned `zword 0.2.6`, prompt template `8`, v0.7.0,
x86-64 Linux ELF real-binary testing (including `/usr/bin/grep`), and
byte-identical artifacts across repeated runs.

## v0.8.0 — Deeper Program Analysis, Pluggable Backends & Output Formats (**planned**)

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

## v0.9.0 — Large-Binary Performance (10,000+ Functions) (**planned**)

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

## v0.10.0 — Schema Freeze, Fuzzing & Release Candidate (**planned**)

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
  `v0.10.0`.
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
