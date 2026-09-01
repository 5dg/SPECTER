# Contributing to SPECTER

SPECTER welcomes defensive static-analysis, reporting, testing, and documentation improvements.

## Non-negotiable boundary

Contributions must not execute submitted samples, invoke shell commands against artifacts, contact extracted indicators, add uncontrolled network enrichment, embed malicious payloads, or silently retain uploaded bytes. Use harmless fixtures in tests.

## Development

```bash
uv sync --group dev
uv run pytest -q
uv run python -m compileall -q specter_api
uv build
```

## Change process

1. Add a focused failing test for each behavior change.
2. Implement the smallest safe change.
3. Keep parser and request limits explicit.
4. Document scoring or detection-rule changes with evidence and limitations.
5. Run the complete quality gates before submitting a pull request.

Format parsers and rule packs require provenance, size/time limits, malformed-input tests, and false-positive regression fixtures.
