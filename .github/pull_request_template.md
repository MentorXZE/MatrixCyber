## Summary

What does this change do, and why?

## Type of change

- [ ] Bug fix
- [ ] New command or check
- [ ] New module
- [ ] Documentation
- [ ] Build or CI
- [ ] Refactor without behaviour change

## Checklist

- [ ] Builds warning-free (`make` with `-Wall -Wextra -Wpedantic`)
- [ ] `make test` passes (minimal and, if relevant, full build)
- [ ] New logic is covered by a unit test or CLI smoke test
- [ ] Human and `--json` output stay consistent
- [ ] No new mandatory dependency; optional features degrade gracefully
- [ ] No shell execution, no unbounded copies, user input validated
- [ ] No secrets or credentials printed, logged or committed
- [ ] Documentation updated (`README.md`, `docs/MODULES.md`, `CHANGELOG.md`)

## Testing performed

```
# commands run and their result
```

## Safety impact

Does this change perform active network operations, require privileges, or
report findings that could be false positives? Explain how that is handled.
