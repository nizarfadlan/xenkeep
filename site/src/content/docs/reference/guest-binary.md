---
title: Guest binary
description: Document the statically linked xenkeep-guest commands and first-boot delivery path.
---

`xenkeep-guest` is a statically linked Rust binary for provisioned Linux VMs. It targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` and depends on no workspace crate. The CLI and guest binary have separate release tags; guest releases use `guest-vX.Y.Z` and are pinned in `versions.lock.yaml`.

## Commands

| Command | Purpose |
| --- | --- |
| `access-reconcile` | Reconcile configured access on an identity host and publish its success metric. |
| `coredns-bootstrap` | Fetch and install the pinned CoreDNS artifact, create its hosts file if absent, and enable the service. |
| `dns-manager [--hosts-file PATH --zone ZONE --cidr CIDR]` | Read or update the managed DNS hosts file. Production mode reads these settings from the bootstrap configuration. |
| `enroll install` | Install guest enrollment service files. |
| `enroll register` | Complete the one-use AppRole enrollment and commit the durable SecretID only after the replacement login succeeds. |
| `enroll reload` | Reload allowlisted guest services after secret material changes. |
| `openbao-install` | Install and configure the pinned OpenBao binary and its service. |
| `openbao-install firewall` | Apply the OpenBao firewall rules. |
| `idp-install` | Install the Keycloak and PostgreSQL identity services. |
| `identity-probe` | Check the configured identity issuer and publish the probe result. |
| `obs-install` | Install the observability services and their configuration. |
| `postgresql-recovery backup-db` | Create a PostgreSQL database backup frame. |
| `postgresql-recovery backup-globals` | Create a PostgreSQL globals backup frame. |
| `postgresql-recovery check-empty` | Confirm that a target PostgreSQL instance is empty before restore. |
| `postgresql-recovery restore` | Restore a validated backup frame. |

These commands are run by cloud-init, systemd, or the CLI over SSH with the required privilege. They are not a replacement for the operator-facing `xenkeep` CLI.

## First-boot delivery

There is no xenkeep binary on a new guest, so cloud-init first runs the embedded POSIX shell script `assets/guest-fetch.sh`. The CLI supplies the pinned guest version, HTTPS archive URL, and SHA-256 from `versions.lock.yaml`. The fetcher checks the platform, validates the approved release URL, verifies the archive digest, extracts only `xenkeep-guest`, and installs it under:

```text
/opt/xenkeep/xenkeep-guest/xenkeep-guest
```

The installer records the artifact digest and switches the stable path to the versioned installation. Re-running cloud-init with the same pin is safe; a conflicting digest fails instead of silently replacing an installation.

The guest needs `curl` and trusted CA certificates for bootstrap. The CLI does not install Python. Cloud-init itself still uses the Python runtime shipped by the Debian base image; xenkeep’s guest helpers are Rust subcommands, not Python scripts.