# Contributing

Thanks for helping improve SentinelRAG. The project is an early scaffold; keep security claims tied to working code and tests.

## Development setup

Follow the local setup in [README.md](README.md). Work from the existing repository root and keep local environments, credentials, databases, model files, and user documents out of Git.

## Changes

- Keep modules focused and preserve existing API behavior unless a change is intentional and documented.
- Enforce access decisions in server-side code. Prompt text is not an authorization boundary.
- Use synthetic documents and secrets in tests.
- Add focused tests for behavior and security decisions.
- Document dependencies and configuration; never commit credentials.
- Do not claim an integration works until it has been exercised against that integration.

## Checks

From `backend`, run:

```powershell
python -m unittest discover -s tests -v
```

Describe any checks that could not run, including external services or platform constraints. Before a pull request, review `git diff` for secrets and generated artifacts.
