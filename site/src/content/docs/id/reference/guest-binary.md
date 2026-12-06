---
title: Biner guest
description: Dokumentasi perintah xenkeep-guest yang ditautkan secara statis dan alur pemasangannya saat boot pertama.
---

`xenkeep-guest` adalah biner Rust yang ditautkan secara statis untuk VM Linux yang dibuat. Targetnya adalah `x86_64-unknown-linux-musl` dan `aarch64-unknown-linux-musl`, tanpa dependensi pada crate workspace mana pun. CLI dan biner guest memiliki tag rilis terpisah; rilis guest menggunakan `guest-vX.Y.Z` dan dikunci dalam `versions.lock.yaml`.

## Perintah

| Perintah | Tujuan |
| --- | --- |
| `access-reconcile` | Rekonsiliasi akses yang dikonfigurasi pada host identitas dan terbitkan metrik keberhasilannya. |
| `coredns-bootstrap` | Ambil dan instal artefak CoreDNS dengan versi terkunci, buat berkas hosts-nya jika belum ada, dan aktifkan layanannya. |
| `dns-manager [--hosts-file PATH --zone ZONE --cidr CIDR]` | Baca atau perbarui berkas hosts DNS yang dikelola. Mode produksi membaca pengaturan ini dari konfigurasi inisialisasi. |
| `enroll install` | Instal berkas layanan pendaftaran guest. |
| `enroll register` | Selesaikan pendaftaran AppRole sekali pakai dan simpan SecretID persisten hanya setelah login pengganti berhasil. |
| `enroll reload` | Muat ulang layanan guest yang diizinkan setelah materi rahasia berubah. |
| `openbao-install` | Instal dan konfigurasikan biner OpenBao dengan versi terkunci beserta layanannya. |
| `openbao-install firewall` | Terapkan aturan firewall OpenBao. |
| `idp-install` | Instal layanan identitas Keycloak dan PostgreSQL. |
| `identity-probe` | Periksa penerbit identitas yang dikonfigurasi dan terbitkan hasil pemeriksaannya. |
| `obs-install` | Instal layanan observabilitas beserta konfigurasinya. |
| `postgresql-recovery backup-db` | Buat frame cadangan basis data PostgreSQL. |
| `postgresql-recovery backup-globals` | Buat frame cadangan objek global PostgreSQL. |
| `postgresql-recovery check-empty` | Pastikan instans PostgreSQL target kosong sebelum pemulihan. |
| `postgresql-recovery restore` | Pulihkan frame cadangan yang telah divalidasi. |

Perintah-perintah ini dijalankan oleh cloud-init, systemd, atau CLI melalui SSH dengan hak akses yang diperlukan. Perintah ini bukan pengganti CLI `xenkeep` yang digunakan operator.

## Pemasangan saat boot pertama

Guest baru belum memiliki biner xenkeep, sehingga cloud-init terlebih dahulu menjalankan skrip shell POSIX tertanam `assets/guest-fetch.sh`. CLI menyediakan versi guest yang dikunci, URL arsip HTTPS, dan SHA-256 dari `versions.lock.yaml`. Skrip pengunduh memeriksa platform, memvalidasi URL rilis yang disetujui, memverifikasi digest arsip, mengekstrak hanya `xenkeep-guest`, lalu menginstalnya di:

```text
/opt/xenkeep/xenkeep-guest/xenkeep-guest
```

Penginstal mencatat digest artefak dan mengalihkan jalur tetap ke instalasi berversi. Menjalankan ulang cloud-init dengan penguncian yang sama aman dilakukan; digest yang bertentangan menyebabkan kegagalan, bukan penggantian instalasi secara diam-diam.

Guest membutuhkan `curl` dan sertifikat CA tepercaya untuk inisialisasi. CLI tidak menginstal Python. Cloud-init sendiri tetap menggunakan runtime Python bawaan image dasar Debian; helper guest xenkeep berupa subperintah Rust, bukan skrip Python.
