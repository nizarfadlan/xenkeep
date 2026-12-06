# ADR-0002: Layered workspace with adapter crates

- Status: Accepted
- Date: 2026-12-06

## Context

The tool orchestrates Xen Orchestra, OpenBao/Vault, Keycloak, Grafana and DNS. Mixing lifecycle logic with transports makes it untestable and couples the tool to specific products. Future front ends (API server, web UI) must reuse the same logic.

## Decision

- `xenkeep-core` holds configuration, domain models, backend traits and the lifecycle engine. It does not own transports.
- `xenkeep-xo`, `xenkeep-secrets` and `xenkeep-kc` are adapters implementing core contracts for one external system each. They depend only on `core`, never on each other.
- `xenkeep-cli` parses arguments, builds adapters and calls core. It contains no lifecycle sequencing.
- New front ends (e.g. a server) are new crates depending on `core`, not copies of CLI logic.

## Consequences

Core is testable with fakes. Replacing a backend means adding an adapter. Cross-adapter shortcuts are rejected in review.
