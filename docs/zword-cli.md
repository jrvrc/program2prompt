# zword CLI interface (verification record)

## Bootstrap environment status

At repository bootstrap on 2026-12-28:

- `zword` is **not installed** (`command -v zword` returned no path).
- `zword --version`, `zword --help`, and all subcommand `--help` output could
  **not** be inspected.
- Therefore **no zword command, subcommand, or flag has been verified** and
  `program2prompt` does not invoke guessed zword flags.

## What is implemented without verified flags

- `Extractor` is a trait with two implementations:
  - `FixtureExtractor`: reads a recorded, normalized JSON fixture and requires
    no `zword` binary. This is what CI and unit/integration tests use.
  - `ZwordCliExtractor`: an adapter for a caller-supplied, already-verified
    argv template. `ZwordCliExtractor::unverified()` (also the CLI default when
    `--fixture` is omitted) returns an actionable error instead of running
    `zword` with guessed arguments. It can be constructed with
    `ZwordCliExtractor::from_verified_args(program, args)` and will append the
    binary path and parse normalized JSON from stdout.
- `program2prompt extract` and `program2prompt build` accept `--fixture <json>`
  for running the deterministic pipeline without `zword`.

## Required verification before wiring the real CLI

Once `zword` is available, run and record verbatim:

```text
zword --version
zword --help
zword <decompile-or-sweep-command> --help
zword <callers-callees-xrefs-command> --help
zword <strings-or-functions-command> --help
```

Then update this file with:

1. Exact pinned `zword` version and binary provenance.
2. Verified subcommands and flags for: function/string extraction,
   callers/callees/xrefs, decompiled bodies (`--emit-c` or equivalent),
   complete/partial status, `// assumes:` markers, and library signature
   matching.
3. The exact `.zword` store handling and JSON/text output shape, and update the
   normalization in `ZwordCliExtractor` accordingly.

## Normalized fixture/adapter JSON schema (v1)

`FixtureExtractor` and `ZwordCliExtractor` both expect normalized JSON:

```json
{
  "schema_version": 1,
  "zword_version": "recorded-version",
  "sig_db_sha256": "hex-or-empty",
  "functions": [
    {
      "id": "fn:0x401000",
      "name": "main",
      "address": 4198400,
      "entry": true,
      "export": true,
      "library": false,
      "status": "complete",
      "body": "int main(void) { return 0; }",
      "assumes": []
    }
  ],
  "imports": [
    { "id": "imp:puts", "name": "puts", "category": "libc" }
  ],
  "strings": [
    { "id": "str:0x402000", "value": "hello" }
  ],
  "globals": [
    { "id": "glb:0x403000", "name": "counter" }
  ],
  "edges": [
    { "from": "fn:0x401000", "to": "imp:puts", "kind": "call" }
  ]
}
```

Edges use canonical IDs. Kinds currently normalized by the pipeline are
`call`, `string`, `import`, `global`, and `xref` (all are preserved as
canonical typed edges; `call` edges feed SCC condensation).

`// assumes:` lines found in a function body are normalized into the
structured `assumes` list. `// zword:` leading boilerplate lines are preserved
in the body until rendering, where repeated boilerplate is deduplicated once
per prompt while `partial` status and `// assumes:` markers are preserved.
