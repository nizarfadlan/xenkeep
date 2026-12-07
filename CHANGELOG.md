# Changelog

All notable changes to xenkeep are documented here. This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Add the bilingual Astro/Starlight documentation site, xenkeep logo, and checksum-verified release installer.
- Add the bilingual xenkeep landing page, shared Starlight theme, and rendered Mermaid architecture diagrams.
- Document the Linux CLI's D-Bus runtime dependency.
- Add the first static guest binary, `xenkeep-guest`, and install the enrollment helper as `xenkeep-enroll`.
- Add native guest commands for DNS, enrollment, identity, service installation, and PostgreSQL recovery; publish independent signed and attested guest archives with checksums and SBOMs.
- Select the artifact architecture with `xo.platform` (`linux-amd64` by default).
- Run IdP access reconciliation through the pinned `xenkeep-guest` binary and remove the legacy Python script.
- Documentation, architecture decision records and AGENTS.md for contributors and AI agents.
- Pinned Rust toolchain (`rust-toolchain.toml`, 1.100.1) and workspace `rust-version`; CI installs the pinned toolchain.
- VM create, enroll, list, and destroy through Xen Orchestra, with DNS registration.
- OpenBao init and unseal: Shamir, or Raft with three nodes plus Transit auto-unseal.
- KV, PKI, SSH CA, and AppRole, with wrapped SecretID delivered through cloud-init and the OpenBao Agent on guests.
- Keycloak realm, clients, groups, and users; OIDC login for OpenBao, XO, and Grafana; `xenkeep ssh` signed certificates.
- Encrypted backup and restore (age) of the OpenBao Raft snapshot plus PostgreSQL.
- Audit log shipping to Loki, plus Prometheus and Grafana.
