---
title: Architecture
description: Trace xenkeep’s Rust workspace, service boundaries, and cloud-init guest delivery.
---

xenkeep is a Rust workspace. Its dependency direction is an invariant recorded in [ADR-0002](https://github.com/nizarfadlan/xenkeep/blob/main/docs/decisions/0002-layered-workspace.md): adapters depend inward on `core`; `core` owns contracts and lifecycle sequencing, but never performs network I/O.

## Service topology

```mermaid
flowchart LR
    operator[Operator] --> cli[xenkeep CLI]
    cli --> xo[Xen Orchestra]
    cli --> infra[infra01: OpenBao and CoreDNS]
    cli --> idp[idp01: Keycloak and PostgreSQL]
    cli --> obs[obs01: Grafana, Loki and Prometheus]
    xo --> vms[Workload VMs]
    infra -->|OpenBao Agent| vms
    idp -->|OIDC| infra
    idp -->|OIDC| xo
    idp -->|OIDC| obs
```

The host names are examples from `config.example.yaml`. A deployment can choose different names and addresses.

## Workspace boundaries

```mermaid
flowchart TD
    cli[xenkeep-cli] --> core[xenkeep-core]
    cli --> xo[xenkeep-xo]
    cli --> secrets[xenkeep-secrets]
    cli --> kc[xenkeep-kc]
    xo --> core
    secrets --> core
    kc --> core
    guest["xenkeep-guest (standalone)"]
```

| Crate | Owns | Must not |
| --- | --- | --- |
| `xenkeep-core` | Config, models, backend traits, lifecycle engine, age backup, access, enrollment | Open network connections or depend on adapters. |
| `xenkeep-xo` | Xen Orchestra REST transport | Depend on `secrets` or `kc`. |
| `xenkeep-secrets` | OpenBao/Vault HTTP client, Raft, and audit devices | Depend on `xo` or `kc`. |
| `xenkeep-kc` | Keycloak Admin REST and Grafana adapters | Depend on `xo` or `secrets`. |
| `xenkeep-cli` | Argument parsing, transport construction, and operator keychain access | Sequence lifecycle steps. |
| `xenkeep-guest` | Static guest-side installers, enrollment, DNS management, and recovery commands | Depend on any workspace crate; this keeps the musl guest build independent of the CLI keychain stack. |

## Provisioning flow

1. `provision infra` creates infrastructure VMs through XO and bootstraps OpenBao (Shamir or three-node Raft with Transit auto-unseal), DNS, PKI, SSH CA, and AppRole.
2. `provision idp` installs Keycloak and PostgreSQL on the identity host.
3. `provision oidc` configures clients for OpenBao, XO, and Grafana.
4. `vm create` creates a workload VM. Cloud-init fetches the pinned guest binary, passes a wrapped one-use SecretID, and starts the OpenBao Agent enrollment flow.

Cloud-init runs the embedded POSIX `assets/guest-fetch.sh` first because the guest binary is not present yet. The fetcher verifies the archive SHA-256 and installs `xenkeep-guest` under `/opt/xenkeep/xenkeep-guest/`. Rust guest logic lives in `crates/guest`; xenkeep does not install Python on guests. See [Guest binary](/reference/guest-binary/).

## Adding a capability

- Add a new external service as an adapter that depends only on `core`; record an architecture decision.
- Implement lifecycle sequencing in `core` against a trait; let the adapter supply I/O.
- Add a new front end as a separate crate depending on `core`; do not copy CLI lifecycle logic.