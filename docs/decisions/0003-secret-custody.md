# ADR-0003: Secret custody

- Status: Accepted
- Date: 2026-12-06

## Context

xenkeep bootstraps a secrets manager and holds root and recovery material at some point. Leaks via files, environment, argv, logs or errors are the main risk.

## Decision

- After bootstrap, no secret lives in `config.yaml` or environment variables; the operator's OS keychain holds credentials. There is no plaintext fallback when the keychain is unavailable.
- Secret values use the `SecretValue` type, which does not print in `Debug`/`Display`. Sensitive CLI input comes from stdin or a file descriptor, not argv.
- Recovery shares and the root token are age-encrypted to separate recipients; no plaintext file or sidecar is written.
- Guests receive only a wrapped, single-use SecretID and authenticate through the OpenBao Agent.
- Only allowlisted audit fields leave a host. Error messages never embed transport response bodies.

## Consequences

Some workflows are less convenient (keychain required). Any new secret flow needs an ADR update and tests proving it does not leak.
