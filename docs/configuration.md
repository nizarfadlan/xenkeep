# Configuration

Start from [`config.example.yaml`](../config.example.yaml) and save it as `config.yaml` (git-ignored). Pass another path with `-c`.

Top-level sections: `versions`, `xo`, `management`, `tls`, `stages`, `infra`, `dns`, `secrets`, `keycloak`, `observability`, `profiles`, `vms`, `backup`.

Rules:

- Replace every `REPLACE` value and every `null` address before use; validation rejects placeholders and unsafe values (for example public binds, addresses outside `dns.cidr`, or network/broadcast addresses).
- `config.yaml` holds references to credential stores (for example `keychain:xenkeep/...`), never tokens or passwords ([ADR-0003](decisions/0003-secret-custody.md)).
- Component versions in `versions:` must match `versions.lock.yaml` ([ADR-0004](decisions/0004-pinned-component-versions.md)).
- `stages` enables or disables `infra`, `idp` and `oidc`.
- Use `--dry-run` to print a plan without changing anything.
