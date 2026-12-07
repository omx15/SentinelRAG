# Contributing

Thanks for helping improve SentinelRAG. Keep security claims tied to working code and tests.

## Development setup

Follow the local setup in [README.md](README.md). Keep local environments, credentials, databases, model files, and user documents out of Git.

## Changes

- Keep modules focused and preserve existing API behavior unless a change is intentional and documented.
- Enforce access decisions in server-side code. Prompt text is not an authorization boundary.
- Use synthetic documents and secrets in tests.
- Add focused tests for behavior and security decisions.
- Document dependencies and configuration; never commit credentials.
- Do not claim an integration works until it has been exercised against that integration.

## Checks

From `backend`, install `requirements-dev.txt` and run:

```powershell
python -m pytest -q
```

Before a pull request, review `git diff` for secrets and generated artifacts. State any checks that could not run, including external services or platform constraints.
