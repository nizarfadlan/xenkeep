# Security

Reporting: see [SECURITY.md](../SECURITY.md). Decision record: [ADR-0003](decisions/0003-secret-custody.md).

## Trust boundaries

| Boundary | Control |
| --- | --- |
| Operator machine | Credentials only in the OS keychain; no plaintext fallback |
| Operator to services | Verified TLS using `tls.ca_bundle` |
| Cloud-init to guest | Only a wrapped, single-use SecretID crosses it |
| Guest to OpenBao | OpenBao Agent with AppRole |
| Hosts to Loki | Only allowlisted audit fields |
| Recovery | age-encrypted shares for five holders plus a root-token holder |

## Rules for code

- Wrap secrets in `SecretValue` (its `Debug` output is redacted).
- Take sensitive CLI input from stdin or a file descriptor.
- Do not include transport response bodies in errors or logs.
- `unsafe` is forbidden ([ADR-0005](decisions/0005-safe-rust-and-quality-gates.md)).
