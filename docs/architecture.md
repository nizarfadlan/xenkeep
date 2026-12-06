# Architecture

xenkeep is a Rust workspace. Rules are binding and recorded in [ADR-0002](decisions/0002-layered-workspace.md).

```mermaid
flowchart TD
    cli[xenkeep-cli] --> core[xenkeep-core]
    cli --> xo[xenkeep-xo]
    cli --> secrets[xenkeep-secrets]
    cli --> kc[xenkeep-kc]
    xo --> core
    secrets --> core
    kc --> core
```

| Crate | Owns | Must not |
| --- | --- | --- |
| `xenkeep-core` | Config, models, backend traits, lifecycle engine, backup (age), access, enrollment | Open network connections; depend on adapters |
| `xenkeep-xo` | Xen Orchestra REST transport | Depend on `secrets` or `kc` |
| `xenkeep-secrets` | OpenBao/Vault HTTP client, Raft, audit devices | Depend on `xo` or `kc` |
| `xenkeep-kc` | Keycloak Admin REST and Grafana adapters | Depend on `xo` or `secrets` |
| `xenkeep-cli` | Argument parsing, transport construction, keychain access | Sequence lifecycle steps |

## Provisioning flow

1. `provision infra`: create infra VMs through XO, bootstrap OpenBao (Shamir, or three-node Raft with Transit auto-unseal), DNS, PKI, SSH CA, AppRole.
2. `provision idp`: Keycloak and PostgreSQL on the identity host.
3. `provision oidc`: OIDC clients for OpenBao, XO and Grafana.
4. `vm create`: create a workload VM; a wrapped SecretID reaches the guest through cloud-init and the OpenBao Agent enrolls it.

Guest scripts and units in `assets/` are embedded with `include_str!` so the binary is self-contained.

## Adding a capability

- New external system: new adapter crate depending only on `core`, plus an ADR.
- New lifecycle step: implement in `core` against a trait; adapters supply the I/O.
- New front end (server, UI): new crate depending on `core`; never copy CLI logic.
