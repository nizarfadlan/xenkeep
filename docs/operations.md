# Operations

## Order

```sh
xenkeep provision infra --acknowledge-custody
xenkeep provision idp
xenkeep provision oidc
xenkeep vm create app01
xenkeep status
```

Each stage is meant to be safely re-runnable. Use `--dry-run` first.

## Custody

`provision infra` produces recovery shares encrypted with age to five holders plus a separate root-token holder. `--acknowledge-custody` confirms all six received their encrypted output. Nothing is written in plaintext.

## Backup and restore

- `xenkeep backup --confirm-quiescent` captures the OpenBao Raft snapshot and PostgreSQL as a paired, age-encrypted set; confirm identity and credential writes are quiesced first.
- `xenkeep backup --dry-run` prints the target deployment identity.
- `xenkeep restore <manifest> --target-deployment <id> --confirm-empty-target` restores onto an empty target. Provide the decryption identity with `--stdin` or `--fd`, never as an argument.

## Access

- `xenkeep kc user create <name> --group <group>` and `xenkeep reconcile-access` manage Keycloak users and group membership.
- `xenkeep ssh <name>` obtains a signed SSH certificate and connects.
- `xenkeep vm enroll <name>` rotates a guest's durable SecretID after the replacement login is verified.
- `xenkeep vm destroy <name> --purge-secrets` removes a VM and its secrets.
