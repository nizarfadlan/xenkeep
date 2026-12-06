---
title: Verify releases
description: Check xenkeep release checksums, GitHub provenance, cosign signatures, and SPDX SBOMs.
---

A `.sha256` file checks that downloaded bytes match the checksum published beside them. It does not independently authenticate the release. Verify the GitHub build provenance and cosign keyless bundle before installing an archive when your policy requires independent release verification.

Install the [GitHub CLI](https://cli.github.com/) and [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) first. The examples use the `v0.1.0` and `guest-v0.1.0` tags; change the tag and target together when verifying another release.

## Verify the CLI release

CLI releases use `vX.Y.Z` tags. The workflow targets Linux and macOS on x86_64 and aarch64. Example: Linux x86_64.

```sh
tag=v0.1.0
target=x86_64-unknown-linux-gnu
archive="xenkeep-${tag}-${target}.tar.gz"
release_dir=$(mktemp -d)
gh release download "$tag" --repo nizarfadlan/xenkeep --dir "$release_dir"

(cd "$release_dir" && shasum -a 256 -c "$archive.sha256")
gh attestation verify "$release_dir/$archive" --repo nizarfadlan/xenkeep

identity="https://github.com/nizarfadlan/xenkeep/.github/workflows/release-cli.yml@refs/tags/$tag"
cosign verify-blob \
  --bundle "$release_dir/$archive.sigstore.json" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$release_dir/$archive"
```

The CLI SBOM is an SPDX JSON file named `xenkeep-${tag}-${target}.spdx.json`, for example `xenkeep-v0.1.0-x86_64-unknown-linux-gnu.spdx.json`.

## Verify the guest release

Guest releases use `guest-vX.Y.Z` tags and target static Linux musl binaries. Cloud-init installs this package from the version and platform pin; do not install it by hand.

```sh
tag=guest-v0.1.0
version=${tag#guest-}
target=x86_64-unknown-linux-musl
archive="xenkeep-guest-${version}-${target}.tar.gz"
release_dir=$(mktemp -d)
gh release download "$tag" --repo nizarfadlan/xenkeep --dir "$release_dir"

(cd "$release_dir" && shasum -a 256 -c "$archive.sha256")
gh attestation verify "$release_dir/$archive" --repo nizarfadlan/xenkeep

identity="https://github.com/nizarfadlan/xenkeep/.github/workflows/release-guest.yml@refs/tags/$tag"
cosign verify-blob \
  --bundle "$release_dir/$archive.sigstore.json" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$release_dir/$archive"
```

The guest SBOM is named `xenkeep-guest-${version}-${target}.spdx.json`, for example `xenkeep-guest-0.1.0-x86_64-unknown-linux-musl.spdx.json`.

## Interpret the checks

- The checksum comparison detects transfer or storage corruption relative to the release’s checksum file.
- `gh attestation verify` verifies GitHub build provenance for the archive. Review the source repository, workflow, tag, and source commit reported by the command.
- `cosign verify-blob` verifies the archive’s keyless signature, the exact release workflow identity, and GitHub’s Actions OIDC issuer.
- The SPDX SBOM lists the binary’s dependency inventory; it is not a signature and does not replace provenance verification.

Keep the verified archive and its verification output together if your change-control process requires an audit trail.