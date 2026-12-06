---
title: Development
description: Run xenkeep’s Rust checks, guest smoke tests, and documentation site locally.
---

The workspace uses the Rust toolchain pinned in `rust-toolchain.toml`; the first Cargo command installs it through rustup. Docker is required for the opt-in compatibility and guest smoke tests. The documentation site uses Node.js 22, recorded in `site/.node-version`.

## Check Rust changes

Run these checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Tests marked `#[ignore]` require Docker. The compatibility workflow starts OpenBao and Vault from `compose.compatibility.yaml`; ordinary workspace tests must not need a network, Docker, or a keychain.

## Smoke-test the guest binary

From the repository root, the guest smoke script builds the static musl binary and runs its safe local test cases in Docker:

```sh
scripts/guest-smoke.sh linux/amd64
scripts/guest-smoke.sh linux/arm64
```

Both architectures run in CI. The ARM64 test proves the binary runs in an ARM64 container; it does not prove deployment on an XCP-ng ARM host.

## Work on the documentation site

Install the locked npm dependencies, start the local server, and build the production site:

```sh
cd site
npm ci
npm run dev
npm run build
```

Use the links in the local preview to check English and Bahasa Indonesia pages. Keep the same file names for translated pages so Starlight can pair them in the language selector. Commit `package-lock.json` when dependencies change.

## Contribute safely

Read [the architecture reference](/reference/architecture/) and [the decision records](https://github.com/nizarfadlan/xenkeep/tree/main/docs/decisions) before changing boundaries or trust flows. Follow [AGENTS.md](https://github.com/nizarfadlan/xenkeep/blob/main/AGENTS.md), use Conventional Commits, and add user-visible changes to `CHANGELOG.md` under `Unreleased`. Never commit `config.yaml`, keys, tokens, `*.pem`, `*.env`, or `target/`.