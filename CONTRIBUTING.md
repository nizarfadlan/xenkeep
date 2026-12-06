# Contributing to xenkeep

Thanks for contributing. Keep changes focused and make operational consequences explicit.

## Prerequisites

- Rust stable.
- Python 3 for asset tests.
- Docker for the opt-in compatibility suite.

## Checks

Run these checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

The opt-in compatibility run mirrors [`.github/workflows/secrets-compatibility.yml`](.github/workflows/secrets-compatibility.yml); it requires Docker and is not part of the ordinary workspace test run.

## Conventions

- Read [AGENTS.md](AGENTS.md) and the relevant ADRs in [docs/decisions](docs/decisions/README.md) first; architecture-significant changes add or supersede an ADR.

- Use Conventional Commits, such as `feat:`, `fix:`, `docs:`, and `chore:`.
- Keep one logical change per pull request.
- Never commit `config.yaml`, credentials, or other secrets.
- Update `CHANGELOG.md` under `Unreleased` for user-visible changes.

Contributions are licensed under Apache-2.0 (inbound = outbound); no CLA is required.
