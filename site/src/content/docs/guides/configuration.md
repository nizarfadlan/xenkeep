---
title: Configure xenkeep
description: Explain every top-level section in config.example.yaml, including platform-specific guest delivery.
---

Start from [`config.example.yaml`](https://github.com/nizarfadlan/xenkeep/blob/main/config.example.yaml), save it as `config.yaml`, and replace every `REPLACE` value and every `null` address before use. `config.yaml` is git-ignored. Pass another file with `-c PATH`.

Validation rejects placeholders and unsafe values, including public binds, addresses outside `dns.cidr`, and network or broadcast addresses. Use `--dry-run` before changing infrastructure.

:::caution[Keep credentials out of config]
`config.yaml` may contain credential-store references such as `keychain:xenkeep/...` and OpenBao secret paths. It must not contain tokens or passwords. See [secret custody](/reference/security/) and [ADR-0003](https://github.com/nizarfadlan/xenkeep/blob/main/docs/decisions/0003-secret-custody.md).
:::

## Top-level sections

| Section | Purpose and important fields |
| --- | --- |
| `versions` | Component versions for OpenBao, Keycloak, PostgreSQL, CoreDNS, Grafana, Prometheus, Loki, Alloy, and node-exporter. Each value must match its entry in `versions.lock.yaml`; versions and artifact URLs are not set independently. |
| `xo` | Xen Orchestra connection and VM placement. `url` is the XO URL; `platform` selects `linux-amd64` or `linux-arm64` guest artifacts. `token_path` is the OpenBao KV path for the XO API token. The first `provision infra` call accepts `XOA_TOKEN` only to migrate the token to this path; later calls use OpenBao and reject the environment fallback. `pool`, `template`, `network`, and `sr` are XO resource IDs. The default platform is `linux-amd64`; use `linux-arm64` only with a supported XCP-ng ARM host. |
| `management` | Operator identity. `user` is the management account; `identity_ref` points to its protected keychain entry; `known_hosts` is the operator’s SSH host-key file. |
| `tls` | `ca_bundle` points to the CA certificate used to verify service TLS. Do not disable certificate verification to work around a bad certificate. |
| `stages` | Enables or disables `infra`, `idp`, and `oidc` lifecycle stages. |
| `infra` | Infrastructure host name, stable `address`, and VM `profile`. The example uses `infra01`. |
| `dns` | Internal `zone`, allowed `cidr`, DNS `host`, managed `hosts_file`, `gateway`, and upstream `resolver`. Addresses must fit the configured CIDR and must not be the network or broadcast address. |
| `secrets` | OpenBao backend address and host, KV `kv_mount` and `kv_prefix`, and `unseal` mode. `recovery.age_recipients` contains five share recipients; `root_token_age_recipient` is separate; `output` is where encrypted initialization data is written. For Transit auto-unseal, configure an independent Transit service and the three `raft.members`; the example defaults to manual unseal and no Raft members. |
| `keycloak` | Identity host and public host, stable `address`, VM `profile`, `realm`, and managed `groups`. The example groups are `infra-admins`, `infra-operators`, and `infra-viewers`. |
| `observability` | Observability host and public host, stable `address`, and VM `profile`; the example uses Grafana, Loki, and Prometheus. |
| `profiles` | Reusable VM sizes: `vcpu`, `memory_gb`, and `disk_gb` for infrastructure, identity, observability, and workload roles. Adjust to the capacity of the pool. |
| `vms` | Workload definitions. Each entry has a `name`, `profile`, requested `secrets`, `ssh_principals`, and optional service `reload` list. Set `enabled: none` to keep an entry disabled. |
| `backup` | Encrypted backup `directory`, age `recipients`, and `retain_count`. Use a separate age recipient from bootstrap recovery custody where appropriate. |

## Select the guest platform

`xo.platform` controls which pinned `xenkeep-guest` archive cloud-init fetches. The default, `linux-amd64`, matches ordinary XCP-ng 8.3 hosts. `linux-arm64` selects the aarch64 guest binary and platform-specific component artifacts; XCP-ng ARM is not generally available, so do not select it for an x86_64 pool.

The guest binary also checks its own compiled architecture when it reads platform-specific pins. It does not trust a value supplied by the guest.

## Keep versions pinned

`versions.lock.yaml` is the source of artifact versions, URLs, platforms, and SHA-256 digests. Keep the configured `versions` values aligned with that lock. A missing or unsupported platform pin blocks installation rather than falling back to an unpinned download. See [Versions and pins](/reference/versions-and-pins/).