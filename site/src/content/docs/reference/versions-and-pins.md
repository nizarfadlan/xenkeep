---
title: Versions and artifact pins
description: Explain the format-2 lock file, per-platform artifacts, and digest update procedure.
---

[`versions.lock.yaml`](https://github.com/nizarfadlan/xenkeep/blob/main/versions.lock.yaml) is the source of component versions, artifact URLs, platforms, and SHA-256 digests. Component versions in `config.yaml` must match the lock. ADR-0004 requires pinned versions and sources; there is no `latest` fallback.

## Format 2

The lock file declares its format and supported guest platforms, then stores artifacts by platform:

```yaml
format: 2
status: resolved
platforms: [linux-amd64, linux-arm64]
components:
  example:
    version: "1.2.3"
    source: https://example.invalid/project/releases/tag/v1.2.3
    artifacts:
      linux-amd64: { url: "https://example.invalid/project/linux-amd64.tar.gz", sha256: <64-hex-digest> }
      linux-arm64: { url: "https://example.invalid/project/linux-arm64.tar.gz", sha256: <64-hex-digest> }
```

`linux-amd64` and `linux-arm64` are separate artifacts. Use `any` for a platform-independent artifact, such as the Keycloak and PostgreSQL source archives. A component with no artifact, such as the container-only `vault-test` entry, cannot be installed on a guest.

The `xo.platform` value in `config.yaml` selects the `xenkeep-guest` archive and platform-specific guest artifacts during provisioning. The guest binary selects its own platform from its compiled architecture. Unsupported architectures and missing pins fail closed.

## Digest sources and meaning

The lock file records SHA-256 digests taken from publisher release metadata and recomputed locally when the pin was added. A digest detects changed or corrupted bytes, but is not a signature and does not prove who published the artifact. Verify xenkeep release signatures and provenance separately; see [Verify releases](/reference/verifying-releases/).

## Update a pin

1. Identify the publisher’s exact release tag and artifact name. Keep the source URL on an approved HTTPS host.
2. Ask the publisher’s release metadata for the asset digest:

   ```sh
   gh api repos/OWNER/REPOSITORY/releases/tags/TAG \
     --jq '.assets[] | select(.name == "ASSET") | .digest'
   ```

   If the publisher metadata has no digest, use the publisher’s checksum file.
3. Download the exact artifact and compute its digest locally with `shasum -a 256 FILE` or `sha256sum FILE`. Confirm the result matches the publisher digest before recording the 64 hexadecimal characters in `versions.lock.yaml`.
4. Update the platform entry and any container metadata together. Do not use floating tags or `latest`.
5. Run the crate tests, workspace checks, and `cargo deny check`. Verify the updated artifact can be fetched and installed in the guest smoke environment.

A missing or null pin blocks installation. Do not add a plaintext or unpinned fallback to get past a failed digest check.