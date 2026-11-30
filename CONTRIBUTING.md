# Contributing to CyberSift

Thanks for helping improve CyberSift. This project is a Linux security tool,
so contributions are reviewed with extra care for correctness, safety and
honest reporting.

## Ground rules

- Only test against systems you own or are authorized to test.
- Do not add code that performs destructive actions by default, silently
  escalates privileges, hides output, or reports findings it has not verified.
- Keep dependencies minimal. A new mandatory dependency needs a strong
  justification; optional features must degrade gracefully at build time.
- Never introduce command injection. Do not pass user input to a shell.
- Never log or print secrets. Password values must never appear in output.

## Development setup

```sh
git clone https://github.com/MentorXZE/MatrixCyber-9.git
cd MatrixCyber-9
sudo apt install build-essential libssl-dev libpcap-dev   # optional deps
make
make test
```

## Coding style

- C11, POSIX/Linux APIs, GCC.
- Follow the existing module layout and naming (`cs_` prefix for public
  symbols, `static` for module internals).
- Keep functions focused; prefer fixed-size buffers with explicit bounds over
  unbounded copies. All user input must be validated.
- The build must stay warning-free with `-Wall -Wextra -Wpedantic`.
- Format with 4-space indentation, 80-column soft limit, braces on the same
  line.

## Adding a module or command

1. Add the command signature to `include/modules/<module>.h`.
2. Implement it under `src/<module>/`.
3. Register it in the command table in `src/cli/cli.c` with a usage string and
   a description.
4. Use the shared output helpers (`cs_kv`, `cs_section`, `cs_findings_*`,
   `cs_json_*`) so human and JSON output stay consistent.
5. Add at least one unit test or CLI smoke check in `tests/`.
6. Document the module in `docs/MODULES.md` and update `CHANGELOG.md`.

## Tests

`make test` must pass. New logic should come with a focused test:

- Pure logic (parsing, scoring, comparisons) → C unit test in `tests/`.
- Command behaviour and JSON shape → add a case to `tests/run_cli_tests.sh`.

If a change cannot be tested in CI (for example libpcap capture requiring
root), document the manual verification in the pull request.

## Commit and pull request expectations

- One logical change per pull request.
- Describe what changed, why, and how it was tested.
- Include the output of `make test` (or explain what could not run).
- Update documentation for user-visible changes.

## Security issues

Do not open a public issue for a vulnerability in CyberSift. Follow
[docs/SECURITY.md](docs/SECURITY.md) instead.

## License

By contributing you agree that your contribution is licensed under the MIT
License (see `LICENSE`).
