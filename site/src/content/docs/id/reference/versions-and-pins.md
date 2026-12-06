---
title: Versi dan penguncian artefak
description: Penjelasan berkas pengunci format 2, artefak per platform, dan prosedur pembaruan digest.
---

[`versions.lock.yaml`](https://github.com/nizarfadlan/xenkeep/blob/main/versions.lock.yaml) adalah sumber versi komponen, URL artefak, platform, dan digest SHA-256. Versi komponen dalam `config.yaml` harus sesuai dengan berkas pengunci tersebut. ADR-0004 mewajibkan penguncian versi dan sumber; tidak ada mekanisme cadangan `latest`.

## Format 2

Berkas pengunci mendeklarasikan format dan platform guest yang didukung, lalu menyimpan artefak berdasarkan platform:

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

`linux-amd64` dan `linux-arm64` merupakan artefak terpisah. Gunakan `any` untuk artefak yang tidak bergantung pada platform, seperti arsip sumber Keycloak dan PostgreSQL. Komponen tanpa artefak, seperti entri `vault-test` yang hanya berupa container, tidak dapat diinstal pada guest.

Nilai `xo.platform` dalam `config.yaml` memilih arsip `xenkeep-guest` dan artefak guest khusus platform saat penyediaan. Biner guest memilih platformnya sendiri berdasarkan arsitektur hasil kompilasi. Arsitektur yang tidak didukung dan penguncian yang hilang menyebabkan operasi ditolak secara aman.

## Sumber dan makna digest

Berkas pengunci mencatat digest SHA-256 yang diambil dari metadata rilis penerbit dan dihitung ulang secara lokal saat penguncian ditambahkan. Digest mendeteksi byte yang berubah atau rusak, tetapi bukan tanda tangan dan tidak membuktikan siapa penerbit artefak. Verifikasi tanda tangan dan asal-usul rilis xenkeep secara terpisah; lihat [Verifikasi rilis](/id/reference/verifying-releases/).

## Perbarui penguncian artefak

1. Identifikasi tag rilis dan nama artefak penerbit secara tepat. Pastikan URL sumber berada pada host HTTPS yang disetujui.
2. Ambil digest aset dari metadata rilis penerbit:

   ```sh
   gh api repos/OWNER/REPOSITORY/releases/tags/TAG \
     --jq '.assets[] | select(.name == "ASSET") | .digest'
   ```

   Jika metadata penerbit tidak memiliki digest, gunakan berkas checksum dari penerbit.
3. Unduh artefak yang tepat dan hitung digest-nya secara lokal dengan `shasum -a 256 FILE` atau `sha256sum FILE`. Pastikan hasilnya cocok dengan digest penerbit sebelum mencatat 64 karakter heksadesimalnya dalam `versions.lock.yaml`.
4. Perbarui entri platform beserta metadata container terkait secara bersamaan. Jangan gunakan tag yang dapat berubah atau `latest`.
5. Jalankan pengujian crate, pemeriksaan workspace, dan `cargo deny check`. Verifikasi bahwa artefak yang diperbarui dapat diambil dan diinstal dalam lingkungan pengujian smoke guest.

Penguncian yang hilang atau null memblokir instalasi. Jangan menambahkan mekanisme cadangan berupa teks biasa atau unduhan tanpa versi terkunci untuk melewati kegagalan pemeriksaan digest.
