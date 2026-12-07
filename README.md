<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="site/src/assets/logo-dark.svg"><img src="site/src/assets/logo-light.svg" alt="xenkeep" width="96"></picture></p>
<h1 align="center">xenkeep</h1>

Provision XCP-ng VMs with OpenBao secrets, PKI and SSH CA, Keycloak OIDC, DNS, backups and observability from one Rust CLI.

[![CI](https://github.com/nizarfadlan/xenkeep/actions/workflows/ci.yml/badge.svg)](https://github.com/nizarfadlan/xenkeep/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](ROADMAP.md)
[![Docs](https://img.shields.io/badge/docs-xenkeep.nizarfadlan.dev-ea580c)](https://xenkeep.nizarfadlan.dev)

## Status

**Alpha; not production-ready.** Review the configuration, recovery, and security procedures before using xenkeep against real infrastructure.

## Features

- Create, enroll, list, and destroy VMs through Xen Orchestra, with DNS registration.
- Initialize and unseal OpenBao with Shamir, or with a three-node Raft cluster and Transit auto-unseal.
- Manage KV, PKI, SSH CA, and AppRole; deliver wrapped SecretIDs through cloud-init and run the OpenBao Agent on guests.
- Manage Keycloak realms, clients, groups, and users; configure OIDC login for OpenBao, XO, and Grafana; issue signed SSH certificates with `xenkeep ssh`.
- Create and restore encrypted (age) backups of the OpenBao Raft snapshot and PostgreSQL.
- Ship audit logs to Loki and provide Prometheus metrics and Grafana dashboards.

## Architecture

```mermaid
flowchart LR
    operator[Operator] --> cli[xenkeep CLI]
    cli --> xo[Xen Orchestra]
    cli --> infra[infra01<br/>OpenBao · CoreDNS]
    cli --> idp[idp01<br/>Keycloak · PostgreSQL]
    cli --> obs[obs01<br/>Grafana · Loki · Prometheus]
    xo --> vms[Workload VMs]
    infra -->|OpenBao Agent| vms
    idp -->|OIDC| infra
    idp -->|OIDC| xo
    idp -->|OIDC| obs
```

| Crate | Responsibility |
| --- | --- |
| `xenkeep-core` | Shared contracts and provisioning engine |
| `xenkeep-xo` | Xen Orchestra transport |
| `xenkeep-secrets` | OpenBao/Vault client |
| `xenkeep-kc` | Keycloak and Grafana adapter |
| `xenkeep-cli` | `xenkeep` binary |
| `xenkeep-guest` | Static guest binary run on provisioned VMs |

## Packages

| Package | Release tag | Targets | Delivery |
| --- | --- | --- | --- |
| `xenkeep` CLI | `vX.Y.Z` | Linux and macOS, x86_64 and aarch64 | Operator machine; install with the script or a verified release archive. |
| `xenkeep-guest` | `guest-vX.Y.Z` | Static Linux musl, x86_64 and aarch64 | Installed by cloud-init from the version pinned in `versions.lock.yaml`. |

## Requirements

- An XCP-ng pool managed by Xen Orchestra.
- A Debian 13 cloud-init VM template.
- A macOS or Linux operator machine with an OS keychain supported by `keyring`.
- On Linux, the D-Bus runtime library (`libdbus-1.so.3`; Debian 13 package `libdbus-1-3`) is required by the Secret Service keychain backend.
- `age` recipients for recovery custody.
- Rust stable only if you build from source.

## Install

Install the latest CLI release:

```sh
curl -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh
```

For a manual release download, checksum verification, or a source install, see the [installation guide](https://xenkeep.nizarfadlan.dev/getting-started/install/). Release archives and matching `.sha256` files are on [GitHub Releases](https://github.com/nizarfadlan/xenkeep/releases).

## Quickstart

Copy the example configuration and replace every `REPLACE` value before provisioning. The [single-host quickstart](https://xenkeep.nizarfadlan.dev/getting-started/quickstart/) explains the one-time XO token migration and recovery-custody steps.

```sh
cp config.example.yaml config.yaml
# Edit config.yaml; replace every REPLACE value.
# For the first infra run, use the hidden XOA_TOKEN flow in the full guide.
xenkeep provision infra --acknowledge-custody
xenkeep provision idp
xenkeep provision oidc
xenkeep vm create app01
xenkeep ssh app01
xenkeep status
```

## Commands

| Command | Purpose |
| --- | --- |
| `xenkeep version` | Print the CLI version. |
| `xenkeep up` | Run the configured end-to-end provisioning workflow. |
| `xenkeep provision infra` | Provision infrastructure services and bootstrap OpenBao. |
| `xenkeep provision idp` | Provision the identity provider. |
| `xenkeep provision oidc` | Configure OIDC integrations. |
| `xenkeep secrets` (`xenkeep bao`) | Check OpenBao status, read/write KV values, or unseal OpenBao. |
| `xenkeep backup --confirm-quiescent` | Create the encrypted paired OpenBao/PostgreSQL backup after confirming writes are quiesced. |
| `xenkeep restore` | Restore a backup manifest to a confirmed empty target deployment. |
| `xenkeep vm create <name>` | Create and enroll a workload VM. |
| `xenkeep vm enroll <name>` | Rotate a guest's durable AppRole SecretID after replacement login succeeds. |
| `xenkeep vm list` | List workload VMs. |
| `xenkeep vm destroy <name>` | Destroy a VM, optionally purging its secrets. |
| `xenkeep destroy vm <name>` | Destroy a VM using the explicit destroy command. |
| `xenkeep status` | Report deployment component and identity status. |
| `xenkeep kc user create <name> --group <group>` | Create a Keycloak user in a group. |
| `xenkeep kc user list` | List Keycloak users. |
| `xenkeep reconcile-access` | Reconcile configured access and identity resources. |
| `xenkeep ssh <name>` | Obtain an SSH certificate and connect to a workload VM. |

## Security model

During the initial infrastructure bootstrap, `XOA_TOKEN` is accepted only to migrate the XO API token into OpenBao; after migration, the environment fallback is disabled. Service credentials live in OpenBao, while operator identities stay in the OS keychain. `config.yaml` holds references, not secrets. Recovery shares are age-encrypted to five holders, with a separate root-token holder. Only allowlisted audit fields leave hosts. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Documentation

Read the [xenkeep documentation](https://xenkeep.nizarfadlan.dev) for architecture, configuration, operations, security, and the [architecture decision records](docs/decisions/README.md).

## Roadmap

See [ROADMAP.md](ROADMAP.md) for planned milestones.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development checks and contribution conventions.

## License

Apache-2.0. See [LICENSE](LICENSE).
