---
title: Konfigurasikan xenkeep
description: Penjelasan setiap bagian tingkat teratas dalam config.example.yaml, termasuk pemasangan guest sesuai platform.
---

Mulai dari [`config.example.yaml`](https://github.com/nizarfadlan/xenkeep/blob/main/config.example.yaml), simpan sebagai `config.yaml`, lalu ganti semua nilai `REPLACE` dan semua alamat `null` sebelum digunakan. `config.yaml` diabaikan oleh Git. Gunakan berkas lain dengan `-c PATH`.

Validasi menolak nilai pengganti dan nilai tidak aman, termasuk pengikatan ke alamat publik, alamat di luar `dns.cidr`, serta alamat jaringan atau broadcast. Gunakan `--dry-run` sebelum mengubah infrastruktur.

:::caution[Jangan simpan kredensial dalam konfigurasi]
`config.yaml` boleh berisi referensi penyimpanan kredensial seperti `keychain:xenkeep/...` dan jalur rahasia OpenBao. Berkas ini tidak boleh berisi token atau kata sandi. Lihat [penyimpanan rahasia](/id/reference/security/) dan [ADR-0003](https://github.com/nizarfadlan/xenkeep/blob/main/docs/decisions/0003-secret-custody.md).
:::

## Bagian tingkat teratas

| Bagian | Tujuan dan kolom penting |
| --- | --- |
| `versions` | Versi komponen untuk OpenBao, Keycloak, PostgreSQL, CoreDNS, Grafana, Prometheus, Loki, Alloy, dan node-exporter. Setiap nilai harus cocok dengan entrinya dalam `versions.lock.yaml`; versi dan URL artefak tidak diatur secara terpisah. |
| `xo` | Koneksi Xen Orchestra dan penempatan VM. `url` adalah URL XO; `platform` memilih artefak guest `linux-amd64` atau `linux-arm64`. `token_path` adalah jalur KV OpenBao untuk token API XO. Pemanggilan `provision infra` pertama menerima `XOA_TOKEN` hanya untuk memindahkan token ke jalur ini; pemanggilan berikutnya menggunakan OpenBao dan menolak fallback lingkungan. `pool`, `template`, `network`, dan `sr` adalah ID sumber daya XO. Platform bawaan adalah `linux-amd64`; gunakan `linux-arm64` hanya dengan host XCP-ng ARM yang didukung. |
| `management` | Identitas operator. `user` adalah akun manajemen; `identity_ref` menunjuk ke entri keychain terlindungnya; `known_hosts` adalah berkas kunci host SSH milik operator. |
| `tls` | `ca_bundle` menunjuk ke sertifikat CA yang digunakan untuk memverifikasi TLS layanan. Jangan menonaktifkan verifikasi sertifikat untuk mengakali sertifikat yang bermasalah. |
| `stages` | Mengaktifkan atau menonaktifkan tahap siklus hidup `infra`, `idp`, dan `oidc`. |
| `infra` | Nama host infrastruktur, `address` tetap, dan `profile` VM. Contoh menggunakan `infra01`. |
| `dns` | `zone` internal, `cidr` yang diizinkan, `host` DNS, `hosts_file` yang dikelola, `gateway`, dan `resolver` hulu. Alamat harus berada dalam CIDR yang dikonfigurasi dan tidak boleh berupa alamat jaringan atau broadcast. |
| `secrets` | Alamat dan host backend OpenBao, `kv_mount` dan `kv_prefix` KV, serta mode `unseal`. `recovery.age_recipients` berisi lima penerima bagian kunci; `root_token_age_recipient` terpisah; `output` adalah lokasi penulisan data inisialisasi terenkripsi. Untuk Transit auto-unseal, konfigurasikan layanan Transit independen dan tiga `raft.members`; contoh secara bawaan menggunakan unseal manual tanpa anggota Raft. |
| `keycloak` | Host identitas dan host publik, `address` tetap, `profile` VM, `realm`, serta `groups` yang dikelola. Grup contoh adalah `infra-admins`, `infra-operators`, dan `infra-viewers`. |
| `observability` | Host observabilitas dan host publik, `address` tetap, serta `profile` VM; contoh menggunakan Grafana, Loki, dan Prometheus. |
| `profiles` | Ukuran VM yang dapat digunakan kembali: `vcpu`, `memory_gb`, dan `disk_gb` untuk peran infrastruktur, identitas, observabilitas, dan beban kerja. Sesuaikan dengan kapasitas pool. |
| `vms` | Definisi beban kerja. Setiap entri memiliki `name`, `profile`, `secrets` yang diminta, `ssh_principals`, dan daftar `reload` layanan opsional. Atur `enabled: none` agar entri tetap dinonaktifkan. |
| `backup` | `directory` cadangan terenkripsi, `recipients` age, dan `retain_count`. Gunakan penerima age yang berbeda dari pemegang materi pemulihan inisialisasi bila diperlukan. |

## Pilih platform guest

`xo.platform` menentukan arsip `xenkeep-guest` dengan versi terkunci yang diambil cloud-init. Nilai bawaan, `linux-amd64`, sesuai dengan host XCP-ng 8.3 biasa. `linux-arm64` memilih biner guest aarch64 dan artefak komponen khusus platform; XCP-ng ARM belum tersedia secara umum, jadi jangan memilihnya untuk pool x86_64.

Biner guest juga memeriksa arsitektur hasil kompilasinya sendiri saat membaca artefak terkunci khusus platform. Biner tidak memercayai nilai yang diberikan oleh guest.

## Pertahankan penguncian versi

`versions.lock.yaml` adalah sumber versi artefak, URL, platform, dan digest SHA-256. Pastikan nilai `versions` yang dikonfigurasi tetap sesuai dengan berkas pengunci tersebut. Penguncian platform yang hilang atau tidak didukung akan memblokir instalasi, bukan beralih ke unduhan tanpa versi terkunci. Lihat [Versi dan penguncian artefak](/id/reference/versions-and-pins/).
