# Contributing

Thank you for helping improve AD OSINT Recon Tool.

## Scope and safety

- Keep this project focused on passive, public-source reconnaissance and username-format generation for explicitly authorized assessments.
- Do not add password spraying, credential validation, brute-force, internal-network discovery, or automated scraping of services that prohibit it.
- Treat every user-supplied hostname and URL as untrusted input. Preserve public-destination checks, disable redirects for outbound requests, and add regression tests for security-sensitive changes.
- Never commit API keys, tokens, customer data, generated reports, or real employee name lists.

## Local development

Use Python 3.11 or newer and a virtual environment:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install --require-hashes -r requirements.lock
python -m pytest -v
pip-audit -r requirements.lock
pip check
```

The weekly/manual GitHub Actions workflow regenerates the full lockfile with the pinned pip-tools resolver, validates hash-locked installs across Python 3.11–3.13, and commits an updated lock only after every matrix job passes. When intentionally changing dependencies, update the direct constraints in requirements.txt or requirements-dev.txt; do not hand-edit requirements.lock.

Network-dependent behavior should be tested with mocks; the test suite must not contact third-party services.

## Pull requests

1. Create a focused branch from `main`.
2. Include tests and documentation for behavior changes.
3. Run the test suite and dependency audit locally.
4. Explain security implications and compatibility changes in the pull request.
5. Do not bundle unrelated refactors with security fixes.

## Versioning and releases

Use Semantic Versioning (`MAJOR.MINOR.PATCH`). Update release notes and user-facing version references in the same pull request. After CI passes on `main`, create an annotated tag such as `v1.2.0` and publish GitHub release notes describing changes, compatibility, and known limitations. Do not publish a release from an unverified CI run.
