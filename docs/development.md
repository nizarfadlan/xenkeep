# Development

Requires the Rust toolchain pinned in `rust-toolchain.toml` (rustup installs it on first `cargo` run; bump it deliberately in a PR), Python 3 (asset tests) and Docker (compatibility suite).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

- Tests marked `#[ignore]` need Docker; they run in the compatibility workflow (`.github/workflows/secrets-compatibility.yml`), which starts OpenBao and Vault from `compose.compatibility.yaml`.
- Tests must be deterministic and must not need a network or keychain unless ignored.
- Before changing architecture, read [decisions/](decisions/README.md) and [architecture.md](architecture.md). Agents also follow [AGENTS.md](../AGENTS.md).
- Commits use Conventional Commits; user-visible changes go in `CHANGELOG.md` under `Unreleased`.
