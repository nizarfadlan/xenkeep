---
title: Verifikasi rilis
description: Periksa checksum rilis xenkeep, bukti asal-usul GitHub, tanda tangan cosign, dan SBOM SPDX.
---

Berkas `.sha256` memeriksa apakah byte yang diunduh cocok dengan checksum yang diterbitkan bersamanya. Berkas ini tidak mengautentikasi rilis secara independen. Verifikasi bukti asal-usul build GitHub dan bundel cosign tanpa kunci sebelum menginstal arsip jika kebijakan Anda mewajibkan verifikasi rilis independen.

Instal [GitHub CLI](https://cli.github.com/) dan [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) terlebih dahulu. Contoh menggunakan tag `v0.1.0` dan `guest-v0.1.0`; ubah tag dan target secara bersamaan saat memverifikasi rilis lain.

## Verifikasi rilis CLI

Rilis CLI menggunakan tag `vX.Y.Z`. Alur kerjanya menargetkan Linux dan macOS pada x86_64 dan aarch64. Contoh: Linux x86_64.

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

SBOM CLI berupa berkas JSON SPDX bernama `xenkeep-${tag}-${target}.spdx.json`, misalnya `xenkeep-v0.1.0-x86_64-unknown-linux-gnu.spdx.json`.

## Verifikasi rilis guest

Rilis guest menggunakan tag `guest-vX.Y.Z` dan menargetkan biner Linux musl statis. Cloud-init menginstal paket ini berdasarkan versi dan platform yang dikunci; jangan menginstalnya secara manual.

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

SBOM guest bernama `xenkeep-guest-${version}-${target}.spdx.json`, misalnya `xenkeep-guest-0.1.0-x86_64-unknown-linux-musl.spdx.json`.

## Pahami hasil pemeriksaan

- Perbandingan checksum mendeteksi kerusakan selama transfer atau penyimpanan berdasarkan berkas checksum rilis.
- `gh attestation verify` memverifikasi asal-usul build GitHub untuk arsip. Tinjau repositori sumber, alur kerja, tag, dan commit sumber yang dilaporkan oleh perintah.
- `cosign verify-blob` memverifikasi tanda tangan arsip tanpa kunci, identitas alur kerja rilis yang tepat, dan penerbit OIDC GitHub Actions.
- SBOM SPDX mencantumkan inventaris dependensi biner; SBOM bukan tanda tangan dan tidak menggantikan verifikasi asal-usul.

Simpan arsip terverifikasi bersama keluaran verifikasinya jika proses pengendalian perubahan Anda mewajibkan jejak audit.
