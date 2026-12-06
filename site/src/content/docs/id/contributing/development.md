---
title: Pengembangan
description: Jalankan pemeriksaan Rust xenkeep, pengujian smoke guest, dan situs dokumentasi secara lokal.
---

Workspace menggunakan toolchain Rust yang dikunci dalam `rust-toolchain.toml`; perintah Cargo pertama akan menginstalnya melalui rustup. Docker diperlukan untuk pengujian kompatibilitas dan smoke guest yang dijalankan secara opsional. Situs dokumentasi menggunakan Node.js 22, yang dicatat dalam `site/.node-version`.

## Periksa perubahan Rust

Jalankan pemeriksaan berikut sebelum membuka pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Pengujian bertanda `#[ignore]` membutuhkan Docker. Alur kerja kompatibilitas menjalankan OpenBao dan Vault dari `compose.compatibility.yaml`; pengujian workspace biasa tidak boleh memerlukan jaringan, Docker, atau keychain.

## Uji smoke biner guest

Dari akar repositori, skrip smoke guest melakukan build biner musl statis dan menjalankan kasus uji lokalnya yang aman di Docker:

```sh
scripts/guest-smoke.sh linux/amd64
scripts/guest-smoke.sh linux/arm64
```

Kedua arsitektur diuji di CI. Pengujian ARM64 membuktikan bahwa biner berjalan dalam container ARM64; pengujian ini tidak membuktikan penerapan pada host XCP-ng ARM.

## Kembangkan situs dokumentasi

Instal dependensi npm yang dikunci, jalankan server lokal, dan build situs produksi:

```sh
cd site
npm ci
npm run dev
npm run build
```

Gunakan tautan dalam pratinjau lokal untuk memeriksa halaman bahasa Inggris dan Bahasa Indonesia. Pertahankan nama berkas yang sama untuk halaman terjemahan agar Starlight dapat memasangkannya dalam pemilih bahasa. Sertakan `package-lock.json` dalam commit saat dependensi berubah.

## Berkontribusi dengan aman

Baca [referensi arsitektur](/id/reference/architecture/) dan [catatan keputusan](https://github.com/nizarfadlan/xenkeep/tree/main/docs/decisions) sebelum mengubah batas atau alur kepercayaan. Ikuti [AGENTS.md](https://github.com/nizarfadlan/xenkeep/blob/main/AGENTS.md), gunakan Conventional Commits, dan tambahkan perubahan yang terlihat oleh pengguna ke `CHANGELOG.md` di bawah `Unreleased`. Jangan pernah memasukkan `config.yaml`, kunci, token, `*.pem`, `*.env`, atau `target/` ke dalam commit.
