---
title: Security model
description: Review xenkeep’s trust boundaries, secret custody rules, and reporting path.
---

xenkeep is alpha and is not production-ready. Review the deployment, recovery, and security procedures before using real infrastructure. Report vulnerabilities privately using the instructions in [SECURITY.md](https://github.com/nizarfadlan/xenkeep/blob/main/SECURITY.md). The secret-custody rules are recorded in [ADR-0003](https://github.com/nizarfadlan/xenkeep/blob/main/docs/decisions/0003-secret-custody.md).

## Trust boundaries

| Boundary | Control |
| --- | --- |
| Operator machine | Credential references point to protected stores; plaintext fallback is disabled. Sensitive operator identities use the OS keychain. |
| Operator to services | Verified TLS uses `tls.ca_bundle`; the client does not disable certificate verification to hide trust failures. |
| Cloud-init to guest | Only a wrapped, single-use AppRole SecretID crosses the user-data boundary. |
| Guest to OpenBao | The OpenBao Agent authenticates with AppRole after enrollment. |
| Artifact delivery | `xenkeep-guest` is pinned by version, HTTPS URL, and SHA-256; the guest fetcher restricts the archive source and validates bytes before install. |
| Hosts to Loki | Only allowlisted audit fields leave the host. Transport response bodies and secret values are not logged. |
| Recovery | Five age-encrypted shares plus a separately encrypted root-token output are held by six custodians. |

## Rules for code and operations

- Keep tokens and passwords out of `config.yaml`, environment variables after bootstrap, command-line arguments, logs, error messages, and `Debug` output.
- Wrap secret values in `SecretValue`; its `Debug` output is redacted.
- Read sensitive CLI input from standard input or a file descriptor, not an argument.
- Never include a transport response body in an error or log.
- `unsafe` Rust is forbidden; external input must not reach `unwrap` or `expect` paths.
- Treat recovery files and keychain access as separate trust boundaries. Do not check credentials, keys, or encrypted custody output into source control.
- Verify published release signatures and provenance independently of the checksum file; see [Verify releases](/reference/verifying-releases/).

Read [Operations](/guides/operations/) before provisioning or restoring a deployment.