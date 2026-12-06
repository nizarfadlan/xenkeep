---
title: Single-host lab quick start
description: Provision a small XCP-ng lab, from configuration through a guest SSH session.
---

This path assumes one XCP-ng pool managed by Xen Orchestra (XO), a Debian 13 cloud-init VM template, and a Linux or macOS operator machine with a supported OS keychain. Prepare age recipients for recovery custody before the first run. xenkeep is alpha; use a disposable lab and review the [security model](/reference/security/) first.

## Prepare the operator machine

1. [Install the CLI](/getting-started/install/).
2. Copy [`config.example.yaml`](https://github.com/nizarfadlan/xenkeep/blob/main/config.example.yaml) to `config.yaml` and replace every `REPLACE` value and every `null` address.
3. Set XO’s URL, pool, template, network, and storage repository IDs. Set the management addresses, DNS zone, gateway, and resolver for the lab.
4. Only for the first bootstrap, supply the XO API token through `XOA_TOKEN` using the hidden shell input below. `provision infra` migrates it to the OpenBao KV path in `xo.token_path`; after migration, the environment fallback is disabled. Keep the operator SSH identity in the OS keychain. Never put a token or password in `config.yaml`.
5. Review the age recipients and output path for recovery material. Keep `config.yaml` local; it is git-ignored.

Use `--dry-run` before changing infrastructure. The first infra dry run also needs `XOA_TOKEN` to read the XO API token; enter it with the hidden prompt below, then unset it. After reviewing the plan, repeat the hidden prompt for the actual bootstrap, which migrates the token into OpenBao and disables the environment fallback.

## Provision infrastructure

```bash
printf 'XO API token: '
read -r -s XOA_TOKEN
printf '\n'
export XOA_TOKEN
xenkeep --dry-run provision infra
unset XOA_TOKEN
```

After reviewing the plan, supply the token again for the actual bootstrap:

```bash
printf 'XO API token: '
read -r -s XOA_TOKEN
printf '\n'
export XOA_TOKEN
xenkeep provision infra --acknowledge-custody
unset XOA_TOKEN
```

This stage creates the infrastructure VM through XO and bootstraps OpenBao, DNS, PKI, the SSH certificate authority, and AppRole. OpenBao uses Shamir unseal by default; a three-node Raft deployment can use an independent Transit service for auto-unseal. The command writes recovery shares encrypted to five age recipients and a separate root-token recipient. `--acknowledge-custody` confirms that all six holders received their encrypted output. Do not continue until custody is confirmed.

## Add identity and OIDC

```sh
xenkeep provision idp
xenkeep provision oidc
```

`provision idp` installs Keycloak and PostgreSQL on the configured identity host. `provision oidc` configures OIDC clients for OpenBao, XO, and Grafana. These stages are safe to re-run after a partial failure; inspect the error and state before retrying an ambiguous initialization.

## Create and connect to a workload VM

Add the workload to `vms:` in `config.yaml`, including its profile and SSH principals, then run:

```sh
xenkeep vm create app01
xenkeep status
xenkeep ssh app01
```

`vm create` creates the guest through XO and enrolls it with OpenBao. The guest fetches its pinned `xenkeep-guest` binary during cloud-init. The `status` report is JSON: each resource has a name, an optional VM ID, and a status. A `Ready` resource is running and its owned DNS records resolve to the expected VM. A missing, stopped, or mismatched required resource is reported as `Degraded`; the CLI prints the report and exits nonzero. Fix the cause and reconcile before connecting.

A successful `xenkeep ssh app01` issues a signed SSH certificate and connects using the configured host identity. The end point of this guide is an authenticated shell on the workload VM.

## Understand the lab hosts

The example separates services by role: `infra01` runs OpenBao and CoreDNS, `idp01` runs Keycloak and PostgreSQL, and `obs01` runs Grafana, Loki, and Prometheus. Workload VMs are declared in `vms:`. Change the hostnames and addresses to match your own pool; the example names are not required.