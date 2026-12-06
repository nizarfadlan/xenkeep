---
title: Mulai cepat untuk lab satu host
description: Siapkan lab XCP-ng kecil, mulai dari konfigurasi hingga sesi SSH pada guest.
---

Panduan ini mengasumsikan satu pool XCP-ng yang dikelola oleh Xen Orchestra (XO), templat VM Debian 13 dengan cloud-init, serta mesin operator Linux atau macOS dengan keychain sistem operasi yang didukung. Siapkan penerima age untuk penyimpanan materi pemulihan sebelum menjalankan perintah pertama. xenkeep masih alfa; gunakan lab sekali pakai dan tinjau [model keamanan](/id/reference/security/) terlebih dahulu.

## Siapkan mesin operator

1. [Instal CLI](/id/getting-started/install/).
2. Salin [`config.example.yaml`](https://github.com/nizarfadlan/xenkeep/blob/main/config.example.yaml) ke `config.yaml`, lalu ganti semua nilai `REPLACE` dan semua alamat `null`.
3. Atur URL XO serta ID pool, templat, jaringan, dan repositori penyimpanannya. Atur alamat manajemen, zona DNS, gateway, dan resolver untuk lab.
4. Hanya untuk bootstrap pertama, berikan token API XO melalui `XOA_TOKEN` menggunakan masukan shell tersembunyi di bawah. `provision infra` memindahkannya ke jalur KV OpenBao pada `xo.token_path`; setelah migrasi, fallback lingkungan dinonaktifkan. Simpan identitas SSH operator di keychain sistem operasi. Jangan simpan token atau kata sandi dalam `config.yaml`.
5. Tinjau penerima age dan lokasi keluaran materi pemulihan. Simpan `config.yaml` secara lokal; berkas ini diabaikan oleh Git.

Gunakan `--dry-run` sebelum mengubah infrastruktur. Dry run infra pertama juga memerlukan `XOA_TOKEN` untuk membaca token API XO; masukkan melalui prompt tersembunyi di bawah, lalu hapus variabelnya. Setelah meninjau rencana, masukkan token kembali untuk bootstrap sebenarnya; proses ini memindahkannya ke OpenBao dan menonaktifkan fallback lingkungan.

## Siapkan infrastruktur

```bash
printf 'Token API XO: '
read -r -s XOA_TOKEN
printf '\n'
export XOA_TOKEN
xenkeep --dry-run provision infra
unset XOA_TOKEN
```

Setelah meninjau rencana, masukkan token kembali untuk bootstrap sebenarnya:

```bash
printf 'Token API XO: '
read -r -s XOA_TOKEN
printf '\n'
export XOA_TOKEN
xenkeep provision infra --acknowledge-custody
unset XOA_TOKEN
```

Tahap ini membuat VM infrastruktur melalui XO dan menginisialisasi OpenBao, DNS, PKI, otoritas sertifikat SSH, serta AppRole. Secara bawaan, OpenBao menggunakan Shamir unseal; penerapan Raft tiga node dapat menggunakan layanan Transit independen untuk auto-unseal. Perintah ini menulis bagian kunci pemulihan yang dienkripsi untuk lima penerima age dan satu penerima token root terpisah. `--acknowledge-custody` mengonfirmasi bahwa keenam pemegang telah menerima keluaran terenkripsi mereka. Jangan melanjutkan sebelum penerimaannya dikonfirmasi.

## Tambahkan identitas dan OIDC

```sh
xenkeep provision idp
xenkeep provision oidc
```

`provision idp` menginstal Keycloak dan PostgreSQL pada host identitas yang dikonfigurasi. `provision oidc` mengonfigurasi klien OIDC untuk OpenBao, XO, dan Grafana. Tahap-tahap ini aman dijalankan ulang setelah kegagalan parsial; periksa kesalahan dan status sebelum mencoba ulang inisialisasi yang hasilnya tidak pasti.

## Buat dan hubungkan ke VM beban kerja

Tambahkan beban kerja ke `vms:` dalam `config.yaml`, termasuk profil dan principal SSH-nya, lalu jalankan:

```sh
xenkeep vm create app01
xenkeep status
xenkeep ssh app01
```

`vm create` membuat guest melalui XO dan mendaftarkannya ke OpenBao. Guest mengambil biner `xenkeep-guest` dengan versi terkunci saat cloud-init berjalan. Laporan `status` berbentuk JSON: setiap sumber daya memiliki nama, ID VM opsional, dan status. Sumber daya `Ready` sedang berjalan dan catatan DNS yang dimilikinya mengarah ke VM yang diharapkan. Sumber daya wajib yang hilang, berhenti, atau tidak sesuai dilaporkan sebagai `Degraded`; CLI mencetak laporan lalu keluar dengan kode bukan nol. Perbaiki penyebabnya dan lakukan rekonsiliasi sebelum menghubungkan diri.

Perintah `xenkeep ssh app01` yang berhasil menerbitkan sertifikat SSH bertanda tangan dan menghubungkan Anda menggunakan identitas host yang dikonfigurasi. Hasil akhir panduan ini adalah shell terautentikasi pada VM beban kerja.

## Pahami host dalam lab

Contoh memisahkan layanan berdasarkan peran: `infra01` menjalankan OpenBao dan CoreDNS, `idp01` menjalankan Keycloak dan PostgreSQL, sedangkan `obs01` menjalankan Grafana, Loki, dan Prometheus. VM beban kerja dideklarasikan dalam `vms:`. Ubah nama host dan alamat sesuai pool Anda sendiri; nama dalam contoh tidak wajib digunakan.
