---
title: Model keamanan
description: Tinjau batas kepercayaan xenkeep, aturan penyimpanan rahasia, dan jalur pelaporan.
---

xenkeep masih alfa dan belum siap digunakan di lingkungan produksi. Tinjau prosedur penerapan, pemulihan, dan keamanan sebelum menggunakan infrastruktur sungguhan. Laporkan kerentanan secara privat dengan mengikuti petunjuk dalam [SECURITY.md](https://github.com/nizarfadlan/xenkeep/blob/main/SECURITY.md). Aturan penyimpanan rahasia dicatat dalam [ADR-0003](https://github.com/nizarfadlan/xenkeep/blob/main/docs/decisions/0003-secret-custody.md).

## Batas kepercayaan

| Batas | Pengendalian |
| --- | --- |
| Mesin operator | Referensi kredensial menunjuk ke penyimpanan terlindung; mekanisme cadangan berupa teks biasa dinonaktifkan. Identitas operator yang sensitif menggunakan keychain sistem operasi. |
| Operator ke layanan | TLS terverifikasi menggunakan `tls.ca_bundle`; klien tidak menonaktifkan verifikasi sertifikat untuk menyembunyikan kegagalan kepercayaan. |
| Cloud-init ke guest | Hanya SecretID AppRole terbungkus sekali pakai yang melintasi batas user-data. |
| Guest ke OpenBao | OpenBao Agent melakukan autentikasi dengan AppRole setelah pendaftaran. |
| Pengiriman artefak | `xenkeep-guest` dikunci berdasarkan versi, URL HTTPS, dan SHA-256; skrip pengunduh guest membatasi sumber arsip dan memvalidasi byte sebelum instalasi. |
| Host ke Loki | Hanya kolom audit yang diizinkan yang meninggalkan host. Isi respons transport dan nilai rahasia tidak dicatat dalam log. |
| Pemulihan | Lima bagian kunci yang dienkripsi dengan age beserta keluaran token root yang dienkripsi secara terpisah dipegang oleh enam penanggung jawab. |

## Aturan untuk kode dan operasi

- Jangan simpan token dan kata sandi dalam `config.yaml`, variabel lingkungan setelah inisialisasi, argumen baris perintah, log, pesan kesalahan, atau keluaran `Debug`.
- Bungkus nilai rahasia dalam `SecretValue`; keluaran `Debug`-nya disamarkan.
- Baca masukan CLI yang sensitif dari masukan standar atau deskriptor berkas, bukan argumen.
- Jangan pernah menyertakan isi respons transport dalam pesan kesalahan atau log.
- Rust `unsafe` dilarang; masukan eksternal tidak boleh mencapai jalur `unwrap` atau `expect`.
- Perlakukan berkas pemulihan dan akses keychain sebagai batas kepercayaan yang terpisah. Jangan memasukkan kredensial, kunci, atau keluaran penyimpanan terenkripsi ke kontrol versi.
- Verifikasi tanda tangan dan asal-usul rilis yang diterbitkan secara independen dari berkas checksum; lihat [Verifikasi rilis](/id/reference/verifying-releases/).

Baca [Operasi](/id/guides/operations/) sebelum menyiapkan atau memulihkan suatu penerapan.
