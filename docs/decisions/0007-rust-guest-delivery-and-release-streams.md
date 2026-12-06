# ADR-0007: Rust guest delivery and release streams

- Status: Accepted
- Date: 2026-12-07

## Context

Guest-side helpers must be self-contained, pinned, and portable across supported Linux architectures. The existing `xenkeep-core` dependency pulls in Linux D-Bus through `keyring`, which prevents a static musl guest build. CLI releases and guest-binary releases also have different consumers and artifact targets.

## Decision

- Every guest helper is a `xenkeep-guest` subcommand. No Python ships in `assets/`. The only guest-side script is `assets/guest-fetch.sh` (POSIX sh). Cloud-init runs it first to install the pinned `xenkeep-guest`, because no xenkeep binary exists before it runs. Cloud-init itself remains Python from the base image; xenkeep does not install `python3`.
- `crates/guest` depends on no workspace crate. This amends ADR-0006's permission to depend on `xenkeep-core`: core pulls `keyring` with D-Bus on Linux, which breaks the static musl build.
- There are two release streams. The CLI is tagged `vX.Y.Z` by `release-cli.yml`. The guest is tagged `guest-vX.Y.Z` by `release-guest.yml`, marked not-latest, and targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`. Each tag must equal its crate version. Every archive ships with `.sha256`, an SPDX SBOM, a cosign keyless bundle (`.sigstore.json`) and GitHub build provenance.
- `versions.lock.yaml` format 2 stores per-platform artifacts. Platforms are `linux-amd64` and `linux-arm64`; `any` marks platform-independent artifacts. Config `xo.platform` selects the guest platform (default `linux-amd64`). Guest-side code selects its platform from its compiled architecture.
- Documentation lives in `site/` (Astro + Starlight) and is deployed by Cloudflare Pages Git integration to `xenkeep.nizarfadlan.dev`.

## Consequences

The guest binary can be statically linked for both supported architectures without pulling in core's Linux desktop/keychain dependencies. Cloud-init needs `curl` and CA trust to bootstrap that binary; cloud-init's own Python runtime remains part of the Debian base image, not a xenkeep-installed dependency. Separate tags let operators update the CLI and guest binary independently while both remain pinned and verifiable. Documentation now has a dedicated bilingual site and deployment path.
