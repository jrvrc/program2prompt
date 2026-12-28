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
scoring, budget planner modes `full` / `slice` / `skeleton`, and canonical
Handlebars prompt rendering with explicit `untrusted_text` fencing.

`zword` was not installed in the bootstrap environment, so its CLI flags have
not been guessed; see [`docs/zword-cli.md`](docs/zword-cli.md). The pipeline can
be exercised end-to-end with normalized recorded JSON fixtures via `--fixture`.

Out of scope for v1: `map_reduce`, Joern integration, and live LLM API calls.

## CLI

```text
program2prompt extract <binary> --db <path> [--fixture <json>]
program2prompt build <binary> --budget <tokens> [--seed <id>]... --out <dir> [--fixture <json>]
program2prompt inspect --db <path>
```

- `extract`: extracts/normalizes into SQLite.
- `build`: runs extract → graph → plan → render and writes `graph.json`,
  `plan.json`, and `prompt-001.md` into `--out`.
- `inspect`: prints node/noise/SCC/token summary counts for an extraction DB.

## Development

```text
cargo fmt --check
cargo clippy -- -D warnings
cargo test
```

License: Apache-2.0.
