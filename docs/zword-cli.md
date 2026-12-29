# zword CLI interface (verified record)

This document records the exact `zword` release and command surface verified
for `ZwordCliExtractor` on 2026-12-28.

## Verified tool provenance

- Repository: `https://github.com/sai2fast/zword`
- Release: `v0.2.6`
- Source commit: `9c99967111a889da95b594ac0f092c4118b0bfb3`
- Release asset:
  `zword-v0.2.6-x86_64-unknown-linux-gnu.tar.gz`
- Asset SHA-256 (matches release `SHA256SUMS`):
  `4191ebc6cee2c2a2ac8c2f4d3767d8c11aab565e17c660b9229c763c77bc406f`
- Installed binary SHA-256:
  `f2b5d7a02ce6f708370f390175ecbb266f22a1bcca066af336fc8bd380915097`
- `zword --version` output:

  ```text
  zword 0.2.6 (commit 9c99967111a8, x86_64-unknown-linux-gnu)
  ```

`ZwordCliExtractor` refuses to run against any other version. The verified CLI
is invoked through a `--zword <path>` program option (default `zword`) and a
`--store <dir>` option (default `.zword`). The store is caller-supplied and
created if missing; it is not written inside output directories.

## Commands used by `ZwordCliExtractor`

All commands emit JSON on stdout unless noted. Paged commands are followed with
`--offset` / `next_offset` until `next_offset` is `null`.

```text
zword --version
zword import <binary> --store <store>
zword inspect <binary>
zword prepare <binary_id> --store <store> --wait --budget-ms 600000
zword sweep-prepare <binary_id> --store <store>
zword sweep-run <binary_id> <sweep_id> --store <store> --all --workers 1
zword sweep-page <binary_id> <sweep_id> --store <store> --offset <n> --limit 128
zword sweep-export <binary_id> --store <store> --output <new-tsv> --workers 1
zword symbols <binary_id> --store <store> --view imports|exports|all --offset <n> --limit 128
zword xref-build <binary_id> <sweep_id> --store <store> --include-data
zword strings-xrefs <binary_id> --store <store> --offset <n> --limit 8 --max-references 128
zword callees <binary_id> <0xfunction_address> --store <store> --detail full --offset <n> --limit 128
```

### Verified quirks and behavior

- **Binary IDs**: `import` returns a 64-character lowercase hex `binary_id`.
  Commands that take `<binary_id>` (sweep, xref, symbols, strings-xrefs) reject
  file paths; always pass the returned ID.
- **`inspect` rejects `--store`**: `zword inspect <path>` only accepts
  `--offset`, `--limit`, and `--pe-detail`. It returns `image.entry` as a hex
  string (or `null` when the image has no entry point, e.g. a shared library).
- **`prepare`**: Builds the function, reference, and string indexes. A
  successful response has `status: "ready"` (and may include volatile index
  IDs). `prepare` must complete before sweeps, xrefs, and string xrefs.
- **Sweep workflow**: `sweep-prepare` returns `sweep_id`.
  `sweep-run --all --workers 1` runs all pending candidates and reports progress
  including `pending`; the adapter repeats the run if `pending > 0`.
  `sweep-page` returns `entries[]` where each `candidate.address` is a decimal
  number and each `result` contains `status`, `graph_status`, and
  `decompilation_status`.
- **`sweep-export` TSV**: The first line is a headerless 4-column TSV:
  `address` (hex), `status`, `pseudocode` (base64 of UTF-8 text), and `pins`
  (JSON with artifact IDs / coverage / line count and volatile timing fields).
  The destination file must not already exist; the adapter writes into a fresh
  temporary directory. `--output` may not be reused across runs.
- **`functions` requires sweep context**: `zword functions` can return
  `status: "sweep_not_prepared"` when no sweep has been prepared. The adapter
  uses `sweep-page` as the authoritative function inventory instead.
- **Symbols**: `symbols --view imports` reports imports with `address: null`
  and `role: "import"`; `--view exports` reports exported functions and
  objects; `--view all` includes defined functions/objects from symbol tables.
  Defined objects (`kind: "object"`, `role` not `"import"`) with an address are
  normalized to `glb:0x...` nodes; exported function addresses mark functions
  with `is_export`.
- **Callees**: `callees ... --detail full` returns both functions (with an
  `address`) and imports (`"import": true` with a name and no address). Import
  thunks such as `puts@plt` appear as discovered functions with
  `named_by: ["import_table"]` and `evidence` containing `"import_thunk"`;
  their call edges to `imp:puts` are captured from the thunk's own callees.
- **String xrefs**: `xref-build ... --include-data` must run before
  `strings-xrefs` to populate `references`. Entries can have
  `string.address: null` for unmapped sections (e.g. `.debug_str`, `.comment`);
  only strings with a mapped virtual address become `str:0x...` nodes.
  `--limit` is 1..=32 and `--max-references` is 1..=128.
- **No bulk call-graph export**: `zword --help` exposes no bulk
  call-edge export command. `sweep-page` reports candidates/results without
  edges; `read` pages one pinned function graph at a time; `xref-build`
  persists an index but `xref-to`/`xref-from` are per-target/per-function
  reference queries (and are used for string/data references, not a bulk call
  graph). The adapter therefore keeps per-function `callees` queries and runs
  them with bounded concurrency controlled by `--jobs`, collecting results by
  sorted source address.
- **Library signatures (`libsig-*`, verified v0.5.0)**: `zword 0.2.6` has no
  global `--sig-db` flag; the verified interface is:
  - `zword libsig-build <static-lib-or-object>... --output <set-file> [--name <name>] [--set-version <version>] --store <store>` (or `--list` / `--system`).
  - `zword libsig-apply <binary_id|path> --store <store> --set-file <set-file> [--no-build-system] [--detail full]`.
  - `zword libsig-matches <binary_id|path> --store <store> --all --detail full`.
  A manually generated self-owned synthetic set file (from a tiny local C
  static library, not committed) produced `libsig-apply` JSON with
  `status: "partial"`, a `sets[]` array, and counts; `libsig-matches --all
  --detail full` returned `status: "complete"`, `next_offset: null`, and
  `rows[]` containing `address` (hex string), `name`, `status`
  (`matched`/`ambiguous`/`rejected`), `shown`, `confidence`, `set`, `id`, and
  `version`, with `table_name` present when a symbol table already names the
  function. `libsig-apply` persists inferred names in the store; rows with
  `status: "matched"` and `shown: true` are the names zword itself shows in
  later answers. The adapter runs `libsig-apply --no-build-system --set-file
  <user-file>` after `prepare` and before sweeps, then `libsig-matches`, tags
  matching functions `library` with `library_provenance: "libsig"`, and
  overrides their display name with the signature name (verified symbol-table
  names where `shown` is false remain untouched). It records the file SHA-256
  as `sig_db_sha256` and `sig_db_provenance: "libsig"`. The adapter does not
  parse the signature file format itself; pinned zword rejects malformed set
  files with a non-zero exit. Path validation in `program2prompt` rejects
  missing paths, directories, symlinks, and files larger than 64 MiB before
  invoking zword. `--fixture` mode does not invoke libsig; fixture library
  flags/provenance are recorded as `inferred`.

- **256-byte string truncation (verified v0.6.0 mitigation)**: `zword 0.2.6`
  silently truncates long string literals at 256 bytes in both
  `strings-xrefs` (`text_truncated` / `byte_length` report the truncation) and
  decompiled bodies (`/* 0x..., truncated, N bytes */`). `program2prompt`
  recovers candidates at or above 250 bytes by reading the NUL-terminated
  bytes at `str:0x...` from the mapped read-only ELF64 segments of the input
  binary (bounds-checked, 8 KiB hard cap). Recovered strings record
  `string_provenance: "binary_bytes"` versus `"zword"`; strings that still hit
  the hard cap or cannot be mapped stay marked `truncated: true` and render a
  `[truncated]` marker. Recovered strings pass through the same untrusted-text
  escaping/fencing as all other binary-derived strings.

## Format validation status (v0.5.0)

`zword 0.2.6` CLI help advertises ELF, PE, and Mach-O inputs (for example
`symbols` pages ELF/Mach-O symbol tables and `strings-build` scans stored ELF,
PE, or Mach-O images). However, the verified real-binary baseline for this
adapter remains **x86-64 Linux ELF** only. An attempt to validate additional
self-owned C/Rust samples failed at the toolchain availability step in this
environment:

- **ARM64 Linux ELF**: no `aarch64-linux-gnu-gcc`, no installed
  `aarch64-unknown-linux-gnu` Rust target; not compiled or validated.
- **Windows PE (`x86_64`)**: no `x86_64-w64-mingw32-gcc` or installed
  `x86_64-pc-windows-gnu` Rust target; not compiled or validated.
- **macOS Mach-O (`x86_64` or `arm64`)**: no `clang`/`zig`/Mach-O linker or
  installed Apple Rust target; not compiled or validated.

`aarch64-linux-gnu-gcc`, `x86_64-w64-mingw32-gcc`, `zig`, and `clang` were all
absent from `PATH`; `rustup target list --installed` showed only
`x86_64-unknown-linux-gnu`. No heavy cross-toolchains were installed, no
proprietary or system binaries were committed, and no cross-format fixtures
were added. Do not claim ARM64/PE/Mach-O support until compiled self-owned
samples pass extraction, planning, rendering, and determinism checks on the
pinned `zword 0.2.6` CLI.

## Normalization and determinism rules

- `complete` / `partial`: The normalized function status is derived from the
  sweep result's `status`, `graph_status`, and `decompilation_status`; any
  `partial` or worse component makes the function `partial`. This captures
  real zword output where `result.status` is `"complete"` but
  `graph_status` is `"partial"`.
- **Untrusted text**: zword 0.2.6 JSON contains no `untrusted_text` field. All
  binary-derived names, symbols, strings, assumptions, and pseudocode are
  treated as untrusted by the pipeline (`untrusted = 1` in SQLite). The prompt
  keeps a top-level security notice, JSON-quotes single-line symbols/strings/
  assumptions on one line (including strings whose only newline is a trailing
  `\n` or `\r\n`, escaping quotes, backslashes, newlines, control characters,
  and delimiter markup), and reserves escaped
  `<untrusted_text kind="body|string" ...>` fences for all bodies and for
  strings with interior newlines.
- **CRT startup callback**: zword 0.2.6 decompiles glibc `_start` as
  `__libc_start_main(main /* 0x... */, ...)` on symbol-rich binaries and
  `__libc_start_main(sub_<hex> /* inferred function start */, ...)` on stripped
  binaries. When an entrypoint passes a resolved function reference as the
  first argument, the adapter emits a distinct `entry_callback` edge instead of
  mislabeling it as a direct `call` instruction. Call-graph traversal and
  planning treat `entry_callback` as call-like while keeping the kind visible.
- **Thunk classification**: real zword 0.2.6 import/PLT thunks carry
  `/* tail call: thunk; ... */` in their pseudocode (and are usually named
  `@plt`). Unnamed `.plt` lazy-resolver code emits only `/* tail call */` and
  is not treated as an import thunk. The renderer collapses one-hop calls
  through `thunk` nodes to the target import while leaving raw graph/plan
  edges unchanged, and thunk bodies are excluded from default plans.
- **`// assumes:` markers**: zword places `// assumes: ...` lines at the start
  of decompiled `pseudocode` (and therefore in sweep TSV bodies). The adapter
  extracts complete marker lines into the structured `assumes` list before
  storing the remaining body; the renderer emits each as an inline JSON-quoted
  `// assumes:` line.
- **Stripping volatile fields**: Raw zword JSON is deserialized into narrow
  structs and never persisted wholesale. Absolute input paths (`input.path`,
  `path`, `source`), timing fields (`elapsed_ms`, `prepare_ms`, `sweep_ms`,
  `export_ms`), and ephemeral IDs (artifact IDs, index IDs, sweep IDs) are
  never written to SQLite, `graph.json`, `plan.json`, or prompts. The
  normalized binary hash is computed independently from the input file bytes.
- **Deterministic iteration**: Nodes, imports, strings, globals, and edges are
  held in `BTreeMap`/`BTreeSet`/sorted vectors before serialization. The adapter
  uses fixed page sizes and `--workers 1` to keep zword output stable between
  runs.

## Recorded fixture inputs

Sanitized outputs captured from the verified `0.2.6` CLI against a tiny local
x86-64 ELF are stored under `tests/fixtures/zword-0.2.6/`:

- `inspect.json`, `prepare.json`, `sweep-page.json`
- `symbols-imports.json`, `symbols-exports.json`
- `callees-main.json`, `strings-xrefs-hello.json`, `decompile-main.json`
- `sample-normalized.json` (normalized extraction for deterministic pipeline
  tests)
- `version.txt`

## Normalized fixture JSON schema (v1)

`FixtureExtractor` consumes the normalized schema written by the adapter's
extraction stage:

```json
{
  "schema_version": 1,
  "zword_version": "0.2.6",
  "sig_db_sha256": "",
  "sig_db_provenance": "none",
  "functions": [
    {
      "id": "fn:0x401000",
      "name": "main",
      "address": 4198400,
      "entry": true,
      "export": true,
      "library": false,
      "library_provenance": "",
      "status": "complete",
      "body": "int main(void) { return 0; }",
      "assumes": []
    }
  ],
  "imports": [
    { "id": "imp:puts", "name": "puts", "category": "io" }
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
`call`, `entry_callback`, `string`, `import`, `global`, and `xref` (all are
preserved as canonical typed edges; `call` and `entry_callback` edges feed
call-graph analysis and SCC condensation).
