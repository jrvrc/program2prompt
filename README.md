# program2prompt

Deterministic pipeline that turns a binary into a canonical call/xref graph and
token-budgeted LLM prompts using `zword` (with recorded fixtures for offline and
CI execution).

The graph, planner, and renderer stages are byte-for-byte deterministic for
identical inputs and pinned tool/tokenizer versions. Only the deferred LLM
generation step (not part of v1) would be non-deterministic.

## Status

v1 implements: SQLite extraction store (`nodes`, `edges`, `bodies`, `meta`),
deterministic noise tagging, Tarjan SCC condensation, structural relevance
scoring, budget planner modes `full` / `slice` / `skeleton` / `map-reduce`
(plus an automatic selector), deterministic digest fallback for oversized
function bodies, selectable offline tokenizers (`p2p-heuristic` by default,
plus embedded-vocabulary `cl100k` / `o200k` via pinned `tiktoken-rs`),
canonical Handlebars prompt rendering with a top-level trust notice, compact inline JSON
quoting for single-line untrusted symbols/strings/assumptions (including
strings with only an optional trailing newline), and escaped
`<untrusted_text>` fences for all bodies and strings with interior newlines. Prompt edges collapse
one-hop calls through import thunks while `graph.json`/`plan.json` retain raw
edges. Entrypoints that pass a resolved callback to `__libc_start_main` gain a
distinct `entry_callback` planning edge rather than a mislabeled direct call.
Imports are classified deterministically into stable categories
(`filesystem`, `io`, `process`, `network`, `memory`, `strings`, `env`, `crypto`,
`signals`, `concurrency`, `runtime`, `other`). Categorized import sections are
sorted by `(category, id)`, show per-category import counts, and omit empty
categories.

`ZwordCliExtractor` integrates the verified `zword` CLI interface recorded in
[`docs/zword-cli.md`](docs/zword-cli.md). It pins **zword 0.2.6** (commit
`9c99967111a8`) and drives its sweep, symbol, string-xref, and callee commands
against a caller-supplied `--store` directory. The normalized extraction can
also be exercised offline with recorded JSON via `--fixture`, which is what CI
and unit/integration tests use.

Out of scope for v1: Joern integration and live LLM API calls. `map-reduce`
planning is deterministic and offline: it emits leaf prompts plus a final
`prompt-reduce.md` synthesis prompt with explicit `depends_on` edges and leaf
summary slots.

## CLI

```text
program2prompt extract <binary> --db <path> [--store <dir>] [--zword <path>] [--jobs <n>] [--tokenizer heuristic|cl100k|o200k] [--fixture <json>]
program2prompt build <binary> --budget <tokens> [--seed entry|<id>]... [--mode auto|full|slice|skeleton|map-reduce] --out <dir> [--store <dir>] [--zword <path>] [--jobs <n>] [--tokenizer heuristic|cl100k|o200k] [--fixture <json>]
program2prompt inspect --db <path> [--tokenizer heuristic|cl100k|o200k]
program2prompt check-citations --db <path> --input <file|->
```

- `extract`: extracts/normalizes into SQLite. Without `--fixture`, invokes the
  pinned `zword` executable (`--zword`, default `zword`) using `--store`
  (default `.zword`).
- `build`: runs extract → graph → plan → render and writes `graph.json`,
  `plan.json`, and prompt files into `--out`.
- `--mode` (default `auto`): `auto` selects `full`, `slice`, or `skeleton`
  from budget and seeds. Explicit `full`, `slice`, `skeleton`, and `map-reduce`
  modes are also available. `map-reduce` packs app-function SCCs in reverse
  topological order into deterministic leaf prompts (`prompt-001.md`, ...)
  each within `--budget`, then emits `prompt-reduce.md` last with inter-batch
  edges, leaf summary slots/JSON schema, and `depends_on` edges in `plan.json`.
  Oversized bodies use compact deterministic digests when they fit; if even a
  digest cannot fit, map-reduce fails naming the minimum budget.
- `--seed entry`: resolves all entrypoints deterministically to app functions:
  entrypoints with outgoing `entry_callback` edges resolve to their app targets
  (e.g. `_start` → `main` on both stripped and symbol-rich binaries), otherwise
  app entrypoints are used directly. A `crt` entrypoint ID may also be passed
  directly when it resolves through `entry_callback` to an app function.
  `plan.json` records canonical sorted/deduplicated `requested_seeds` and
  `resolved_seeds`.
- `--jobs <n>` (default `min(available_parallelism, 4)`): bounded worker count
  for per-function `zword callees` extraction. Results are merged by canonical
  node ID, so `--jobs 1` and `--jobs 4` produce byte-identical artifacts.
- `--tokenizer` (default `heuristic`): `heuristic` selects the pinned
  `p2p-heuristic` tokenizer (`1`); `cl100k` and `o200k` select embedded BPE
  vocab tables from `tiktoken-rs` (`0.12.1`) with no runtime network downloads.
  The tokenizer name/version is recorded in SQLite `meta`, `graph.json` /
  `plan.json` tool metadata, and prompt headers.
- `check-citations`: extracts unique canonical IDs (`fn:0x...`, `imp:...`,
  `str:0x...`, `glb:0x...`) from `--input <file|->` (`-` reads stdin), checks
  them against the SQLite `nodes` table, prints a sorted JSON report with
  `valid`, `missing`, and `counts`, and exits non-zero when any cited ID is
  missing.
- `inspect`: prints node/noise/SCC/token summary counts for an extraction DB.

Example with a real binary:

```text
program2prompt build ./target.bin --budget 100000 --out out --store .zword-run1
```

Running twice against separate fresh stores produces byte-identical
`graph.json`, `plan.json`, and `prompt-001.md`.

## Development

```text
cargo fmt --check
cargo clippy -- -D warnings
cargo test
```

License: Apache-2.0.
