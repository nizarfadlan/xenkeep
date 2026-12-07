---
title: Arsitektur
description: Telusuri workspace Rust xenkeep, batas layanan, dan pemasangan guest melalui cloud-init.
---

xenkeep adalah workspace Rust. Arah dependensinya merupakan aturan tetap yang dicatat dalam [ADR-0002](https://github.com/nizarfadlan/xenkeep/blob/main/docs/decisions/0002-layered-workspace.md): adapter bergantung ke arah dalam pada `core`; `core` memiliki kontrak dan mengatur urutan siklus hidup, tetapi tidak pernah melakukan I/O jaringan.

## Topologi layanan

```mermaid
flowchart LR
    operator[Operator] --> cli[xenkeep CLI]
    cli --> xo[Xen Orchestra]
    cli --> infra[infra01: OpenBao dan CoreDNS]
    cli --> idp[idp01: Keycloak dan PostgreSQL]
    cli --> obs[obs01: Grafana, Loki, dan Prometheus]
    xo --> vms[VM beban kerja]
    infra -->|OpenBao Agent| vms
    idp -->|OIDC| infra
    idp -->|OIDC| xo
    idp -->|OIDC| obs
```

Nama host di atas merupakan contoh dari `config.example.yaml`. Suatu penerapan dapat memilih nama dan alamat lain.

## Batas workspace

```mermaid
flowchart TD
    cli[xenkeep-cli] --> core[xenkeep-core]
    cli --> xo[xenkeep-xo]
    cli --> secrets[xenkeep-secrets]
    cli --> kc[xenkeep-kc]
    xo --> core
    secrets --> core
    kc --> core
    guest["xenkeep-guest (mandiri)"]
```

| Crate | Tanggung jawab | Larangan |
| --- | --- | --- |
| `xenkeep-core` | Konfigurasi, model, trait backend, mesin siklus hidup, pencadangan age, akses, pendaftaran | Membuka koneksi jaringan atau bergantung pada adapter. |
| `xenkeep-xo` | Transport REST Xen Orchestra | Bergantung pada `secrets` atau `kc`. |
| `xenkeep-secrets` | Klien HTTP OpenBao/Vault, Raft, dan perangkat audit | Bergantung pada `xo` atau `kc`. |
| `xenkeep-kc` | Adapter Keycloak Admin REST dan Grafana | Bergantung pada `xo` atau `secrets`. |
| `xenkeep-cli` | Penguraian argumen, pembuatan transport, dan akses keychain operator | Mengatur urutan langkah siklus hidup. |
| `xenkeep-guest` | Penginstal statis di sisi guest, pendaftaran, pengelolaan DNS, dan perintah pemulihan | Bergantung pada crate workspace mana pun; ini menjaga build guest musl tetap independen dari tumpukan keychain CLI. |

## Alur penyediaan

1. `provision infra` membuat VM infrastruktur melalui XO dan menginisialisasi OpenBao (Shamir atau Raft tiga node dengan Transit auto-unseal), DNS, PKI, SSH CA, serta AppRole.
2. `provision idp` menginstal Keycloak dan PostgreSQL pada host identitas.
3. `provision oidc` mengonfigurasi klien untuk OpenBao, XO, dan Grafana.
4. `vm create` membuat VM beban kerja. Cloud-init mengambil biner guest dengan versi terkunci, meneruskan SecretID terbungkus sekali pakai, dan memulai alur pendaftaran OpenBao Agent.

Cloud-init menjalankan skrip POSIX `assets/guest-fetch.sh` yang tertanam terlebih dahulu karena biner guest belum tersedia. Skrip pengunduh memverifikasi SHA-256 arsip dan menginstal `xenkeep-guest` di bawah `/opt/xenkeep/xenkeep-guest/`. Logika guest Rust berada dalam `crates/guest`; xenkeep tidak menginstal Python pada guest. Lihat [Biner guest](/id/reference/guest-binary/).

## Menambahkan kemampuan

- Tambahkan layanan eksternal baru sebagai adapter yang hanya bergantung pada `core`; catat keputusan arsitekturnya.
- Implementasikan pengurutan siklus hidup dalam `core` melalui trait; biarkan adapter menyediakan I/O.
- Tambahkan antarmuka baru sebagai crate terpisah yang bergantung pada `core`; jangan menyalin logika siklus hidup CLI.
