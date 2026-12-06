# ADR-0001: Record architecture decisions

- Status: Accepted
- Date: 2026-12-06

## Context

xenkeep handles credentials and infrastructure lifecycle. Contributors and AI agents need to know which design constraints are deliberate so changes do not erode them.

## Decision

Record architecture-significant decisions as ADRs in `docs/decisions/`, numbered sequentially. `AGENTS.md` references them as binding constraints. A change that contradicts an ADR must include a superseding ADR.

## Consequences

Design intent is reviewable in pull requests. Small overhead for architecture-significant changes only.
