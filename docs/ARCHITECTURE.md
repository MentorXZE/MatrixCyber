# Architecture

CyberSift is a single binary composed of loosely coupled modules behind one
CLI. The design favours small, reviewable C files, explicit bounds and no
hidden global state (with the exception of read-only caches inside a module).

## Layering

```
                 +-------------------------------+
                 |            src/cli            |  parsing, dispatch, help
                 +---------------+---------------+
                                 |
                 +---------------v---------------+
                 |           src/core            |  cs_ctx, output, findings
                 +---------------+---------------+
                                 |
     +---------------------------+---------------------------+
     |            |              |            |              |
  system       network      vulnerability  password        web / files / logs
     |            |              |            |              |
     +---------------------------+---------------------------+
                                 |
                 +---------------v---------------+
                 |           src/utils           |  strings, fs, JSON, HTTP,
                 +-------------------------------+  SHA-256, RNG, net helpers
```

- **`include/cybersift.h`** defines `cs_ctx` (JSON mode, colour, verbose,
  report stream), `cs_opts` (parsed flags), severity levels and the findings
  API. Every module includes it through its own header.
- **`src/core/output.c`** owns all user-visible output. Human helpers write to
  stdout and the optional report stream; `cs_json_*` writes a valid JSON
  document with automatic comma handling. Human helpers are no-ops in JSON
  mode, which keeps command code simple.
- **`src/core/findings.c`** stores findings in a growable array, sorts by
  severity then title, and renders them as human text or JSON.
- **`src/utils`** provides reusable primitives: bounded string helpers,
  filesystem walking, SHA-256 (FIPS 180-4), a read-only JSON parser, an
  HTTP/HTTPS client (OpenSSL optional), cryptographically secure randomness,
  URL/CIDR/port parsing and procfs address decoding.
- **Modules** contain only command logic and domain rules. They never parse
  raw `argv`; the CLI passes parsed options and positional arguments.

## Command contract

Every command has the signature:

```c
int cs_cmd_<module>_<name>(cs_ctx *ctx, const cs_opts *opt,
                           int npos, char **pos);
```

Rules:

1. Validate arguments before producing output; return `CS_EXIT_USAGE` on bad
   input and print an actionable message with `cs_error`.
2. Emit either a complete human report or exactly one JSON document rooted at
   `cs_json_root_begin` / `cs_json_root_end`.
3. Add observations as findings, not ad-hoc warnings, when they carry a
   severity and remediation.
4. Return `CS_EXIT_OK` on success, `CS_EXIT_ERROR` on runtime failure,
   `CS_EXIT_DENIED` when the user declines a confirmation.

## Options

Global options are parsed once into `cs_opts`: `--json`, `--no-color`,
`--verbose`, `--yes`, `--timeout`, `--report`, plus per-module options
`--file`, `--manifest`, `--db`, `--ports`, `--iface`, `--username`, `--depth`,
`--length`, `--count`, `--all`, `--create`, `--stdin`. Numeric options are
range-checked in the parser; commands re-check values they depend on.

## Error handling and memory

- Allocation failures are treated as fatal for the current command and produce
  `CS_EXIT_ERROR`; partial results already printed remain valid.
- Every dynamic buffer has an explicit capacity and centralised growth helper.
- Command code frees owned memory before returning; findings and package
  inventories have dedicated free functions.
- The password module scrubs plaintext buffers best-effort after analysis.

## Optional features

`HAVE_OPENSSL` and `HAVE_PCAP` are defined by the Makefile when the
corresponding development files are present (or forced with
`WITH_OPENSSL`/`WITH_PCAP`). Both branches are compiled and unit/smoke tested
in CI; when absent, commands return a clear message describing the missing
dependency and the rebuild command.

## Adding a module

1. Create `include/modules/<name>.h` with the command prototypes.
2. Implement commands under `src/<name>/`.
3. Register each command in `src/cli/cli.c` (group, name, usage, description,
   function). The Makefile discovers `src/**/*.c` automatically.
4. Document the module in `docs/MODULES.md`, add tests, update the README
   feature table and `CHANGELOG.md`.

No build-system edit is required for a new source file.
