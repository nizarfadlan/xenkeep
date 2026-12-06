---
title: Operate a xenkeep deployment
description: Provision services in order, confirm recovery custody, manage backups, and control access.
---

Provisioning stages are designed to be safe to re-run. Start with `--dry-run`, review the plan, and investigate any partial failure before retrying. Never repeat an initialization whose result is ambiguous.

## Provision in order

```sh
xenkeep provision infra --acknowledge-custody
xenkeep provision idp
xenkeep provision oidc
xenkeep vm create app01
xenkeep status
```

`infra` creates the infrastructure host through Xen Orchestra and bootstraps OpenBao, DNS, PKI, SSH CA, and AppRole. `idp` installs Keycloak and PostgreSQL. `oidc` configures OpenBao, XO, and Grafana clients. `vm create` creates and enrolls a workload guest through cloud-init.

`xenkeep status` prints a JSON report. Check every required resource in `resources`; `Ready` means the VM is running and its owned DNS records resolve to the expected VM. A `Degraded` or `Pending` status causes a nonzero exit after the report is printed. Disabled workloads are not required.

## Confirm recovery custody

`provision infra` produces recovery shares encrypted with age for five holders, plus a separate root-token holder. `--acknowledge-custody` confirms all six holders received their encrypted output. Nothing is written in plaintext. Store the encrypted output in the configured custody location and keep the holders independent.

## Back up and restore

- `xenkeep backup --confirm-quiescent` creates a paired, age-encrypted OpenBao Raft snapshot and PostgreSQL backup. Confirm identity and credential writes are quiesced before running it.
- `xenkeep backup --dry-run` prints the target deployment identity without creating a backup.
- `xenkeep restore MANIFEST --target-deployment ID --confirm-empty-target` restores to a confirmed empty deployment. Supply the decryption identity through `--stdin` or `--fd`, never as a command-line argument.

Keep the manifest with its paired backup files. Test restore procedures against an empty lab target before relying on a recovery plan.

## Manage access

| Command | Result |
| --- | --- |
| `xenkeep kc user create NAME --group GROUP` | Reconcile a Keycloak user into a configured group. |
| `xenkeep kc user list` | List users and their group memberships. |
| `xenkeep reconcile-access` | Reconcile configured access and identity resources. |
| `xenkeep ssh NAME` | Obtain a signed SSH certificate and connect to a workload VM. |
| `xenkeep vm enroll NAME` | Rotate a guest’s durable AppRole SecretID after replacement login succeeds. |
| `xenkeep vm destroy NAME --purge-secrets` | Destroy a VM and remove its secrets. |

The `--purge-secrets` option is destructive. Confirm that the VM and its secrets are no longer needed before using it.