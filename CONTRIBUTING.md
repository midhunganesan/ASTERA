# Contributing to Live Security Guard

Thank you for contributing to **Live Security Guard**.

## Security & Architecture Invariants

1. **Gateway-first execution:** No planner, assistant, or tool wrapper may import direct filesystem, database, SMTP, or subprocess connectors to bypass `PolicyEngine`.
2. **Contract stability:** Keep public model names and enum values in `contracts/` additive only.
3. **Default-deny:** Policy evaluations must fail closed (`DENY`) on gateway errors, unknown tools, unallowlisted paths, or unsafe SQL.
4. **No real secrets:** Use synthetic fixtures only; verify redaction before persistence or logging.

## Local Development Checks

Run before opening a pull request:

```bash
ruff check .
mypy --strict agent_module contracts guard
bandit -r agent_module contracts guard -q
pytest --cov --cov-fail-under=95
```

