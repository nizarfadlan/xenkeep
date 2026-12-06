# ADR-0004: Pinned component versions

- Status: Accepted
- Date: 2026-12-06

## Context

Guests install OpenBao, Keycloak, Caddy, Grafana and others. Unpinned downloads are a supply-chain risk and make deployments irreproducible.

## Decision

`versions.lock.yaml` is the only source of component versions, artifact URLs and digests. Installation refuses unresolved (null) pins. Pins carry the publisher source and a SHA-256 or image digest. Updating a pin is a reviewed change.

## Consequences

Upgrades are explicit and auditable. Releases stay blocked until every pin is resolved (ROADMAP v0.1).
