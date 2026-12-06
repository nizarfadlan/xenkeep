# AGENTS.md

Rules for AI agents and humans changing xenkeep. Architecture decisions live in [`docs/decisions/`](docs/decisions/); read the relevant ADR before changing the area it covers. If a change contradicts an ADR, do not proceed: write a new ADR that supersedes it and get maintainer approval first.

## Architecture invariants

1. **Layering** ([ADR-0002](docs/decisions/0002-layered-workspace.md)). Dependencies point inward only: `cli` -> `xo`/`secrets`/`kc` -> `core`; `guest` depends on no workspace crate (static musl, ADR-0007). `core` owns lifecycle sequencing, contracts (traits, models, config) and never performs network I/O itself. Adapter crates never depend on each other. The CLI only parses arguments and builds transports.
2. **Secret custody** ([ADR-0003](docs/decisions/0003-secret-custody.md)). No secret in `config.yaml`, env vars (after bootstrap), argv, logs, error messages or `Debug` output. Use `SecretValue`, the OS keychain and age encryption. Never add a plaintext fallback.
3. **Pinned supply chain** ([ADR-0004](docs/decisions/0004-pinned-component-versions.md)). Component versions, URLs and digests come only from `versions.lock.yaml`. Never hardcode a version or use `latest`. A null pin blocks installation.
4. **Safe Rust** ([ADR-0005](docs/decisions/0005-safe-rust-and-quality-gates.md)). `unsafe` is forbidden. No `unwrap`/`expect` on external input. Errors use the shared `Error` type; messages must not embed transport response bodies.
5. **Guest assets** (units, configs, `guest-fetch.sh`) are embedded with `include_str!`; the CLI binary must stay self-contained. Guest logic lives in `xenkeep-guest`, never in Python.
6. **Idempotence.** Provisioning steps must be safe to re-run; never replay an ambiguous initialization.

## Change workflow

- Read the ADRs and the module you touch. Reuse existing patterns; do not introduce a second convention.
- Architecture-significant change (new crate, new dependency direction, new external system, new secret flow, new trust boundary, changed default): add or supersede an ADR in the same PR. Copy [`docs/decisions/0000-template.md`](docs/decisions/0000-template.md); numbers are sequential and never reused.
- Adding a dependency: justify it in the PR, prefer one already in `Cargo.lock`, and it must pass `cargo deny check`. No git or unknown-registry dependencies.
- User-visible change: add a line under `Unreleased` in `CHANGELOG.md`.
- New logic gets a test next to the code (`#[cfg(test)]`) or in `crates/<crate>/tests/`. Tests must be deterministic and must not need network, Docker or a keychain unless marked `#[ignore]`.
- Commits follow Conventional Commits; one logical change per commit.

## Required checks (all must pass before you finish)

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Fix lint causes; use `#[allow]` only for a proven false positive with a one-line reason.

## Never

- Commit `config.yaml`, keys, tokens, `*.pem`, `*.env` or `target/`.
- Log, print or serialize secret material, or put it in a test fixture that looks real.
- Bypass a failing check, skip hooks, or weaken a test to make it pass.
- Edit `Cargo.lock` by hand, or `versions.lock.yaml` pins without the publisher source and digest.
- Rename or remove a public CLI flag, config key or `XENKEEP_*` variable without a CHANGELOG entry.

## Map

| Path | Purpose |
| --- | --- |
| `crates/core` | Config, contracts, engine, backup, access, enrollment |
| `crates/xo` | Xen Orchestra REST transport |
| `crates/secrets` | OpenBao/Vault client, Raft, audit |
| `crates/kc` | Keycloak and Grafana adapters |
| `crates/cli` | `xenkeep` binary |
| `crates/guest` | `xenkeep-guest` binary run on provisioned VMs |
| `assets/` | Guest units, configs and the `xenkeep-guest` fetcher embedded in the CLI |
| `site/` | Docs site (Astro + Starlight), deployed to xenkeep.nizarfadlan.dev |
| `versions.lock.yaml` | Pinned component versions and digests |
| `docs/decisions/` | Architecture decision records |
