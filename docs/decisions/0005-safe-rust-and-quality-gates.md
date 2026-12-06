# ADR-0005: Safe Rust and quality gates

- Status: Accepted
- Date: 2026-12-06

## Context

The tool touches credentials and infrastructure; memory-safety bugs and unreviewed dependencies are unacceptable.

## Decision

- `unsafe_code` is forbidden workspace-wide (`[workspace.lints]`).
- CI must pass `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --workspace` and `cargo deny check` before merge.
- Dependencies come from crates.io only and must satisfy `deny.toml` (license allowlist, advisories, no wildcards).
- The workspace builds on current stable Rust; there is no MSRV pin until a release policy is decided.

## Consequences

New toolchain lints are fixed as they appear. Needing `unsafe` requires a superseding ADR.
