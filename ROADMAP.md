# Roadmap

Milestones are ordered; each milestone depends on the previous one.

## v0.1 — First public release

**Goal:** Make xenkeep installable and usable by a new operator using the published docs.

- [x] Resolve every null pin in `versions.lock.yaml`.
- [x] Publish tagged release binaries for Linux and macOS (x86_64, aarch64) with checksums and build provenance.
- [x] Publish the documentation site (Astro + Starlight) at https://xenkeep.nizarfadlan.dev.
- [x] Document a single-host lab quickstart.

**Done when:** A new user goes from release download to `xenkeep ssh app01` by following the docs alone.

## v0.2 — API server and job engine

**Goal:** Expose provisioning through an authorized API while reusing the core engine.

- [ ] Add `xenkeep-server` (Axum 0.8), calling the same `xenkeep-core`.
- [ ] Add a PostgreSQL store for jobs and audit.
- [ ] Run provisioning as async jobs and stream progress over SSE.
- [ ] Add OIDC login with HttpOnly session cookies so tokens never reach the browser.
- [ ] Map Keycloak groups to RBAC: `infra-admins` full access, `infra-operators` VM lifecycle, and `infra-viewers` read-only.
- [ ] Add CLI remote mode targeting the server.

**Done when:** `up`, `vm create/destroy`, and `status` work through the API with group-based authorization.

## v0.3 — Xenkeep Studio (web UI)

**Goal:** Provide an accessible web interface backed by the API server.

- [ ] Add `xenkeep-web` (Leptos 0.8, SSR + hydrate), served by the server.
- [ ] Add a dashboard of `status` rows and a VM list with create/destroy actions.
- [ ] Show provisioning stages with live job logs.
- [ ] Add a secrets browser that shows metadata only and never secret values.
- [ ] Add Keycloak users and groups, plus backups and restore-drill history.
- [ ] Meet WCAG 2.2 AA and support keyboard operation.

**Done when:** Every main CLI command can be performed in the browser with permissions matching Keycloak groups.

## v0.4 — Lifecycle automation

**Goal:** Reduce manual maintenance and detect degraded or stale deployments.

- [ ] Drive component upgrades from `versions.lock.yaml`.
- [ ] Automatically rotate TLS certificates, AppRole SecretIDs, and service credentials.
- [ ] Schedule backups with retention enforcement and automated restore drills.
- [ ] Alert on stale reconciliation and failed backups.

**Done when:** upgrades, rotations, backups, restore drills, and alerts operate on schedule without manual orchestration.

## v0.5 — OpenTofu/Terraform provider

**Goal:** Manage xenkeep resources declaratively through the v0.2 API.

- [ ] Build provider `nizarfadlan/xenkeep` on the v0.2 API.
- [ ] Add resources `xenkeep_vm`, `xenkeep_user`, and `xenkeep_secret_path`.
- [ ] Add data source `xenkeep_status`.

**Done when:** The provider can plan, apply, and refresh the listed resources and data source through the API.

## v0.6 — Multi-pool and multi-site

**Goal:** Manage deployments spanning multiple XCP-ng pools and sites.

- [ ] Support multiple XCP-ng pools and XO instances per deployment.
- [ ] Support per-site DNS zones and OpenBao performance/DR replication where supported.
- [ ] Add site-aware placement.

**Done when:** A deployment can reconcile resources across multiple configured sites with site-specific placement and DNS.

## Ongoing

**Goal:** Improve release trust, guest coverage, and accessibility of project documentation.

- [x] Supply-chain hardening: SBOM per release and signed artifacts.
- [x] Make guests arm64-ready (per-platform pins, aarch64 `xenkeep-guest`); real arm64 guests await XCP-ng ARM GA.
- [x] Translate documentation (Bahasa Indonesia).
