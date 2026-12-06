---
title: Operasikan penerapan xenkeep
description: Siapkan layanan secara berurutan, konfirmasikan penerimaan materi pemulihan, kelola cadangan, dan kendalikan akses.
---

Tahap penyediaan dirancang agar aman dijalankan ulang. Mulai dengan `--dry-run`, tinjau rencananya, dan selidiki kegagalan parsial sebelum mencoba lagi. Jangan mengulangi inisialisasi yang hasilnya tidak pasti.

## Siapkan secara berurutan

```sh
xenkeep provision infra --acknowledge-custody
xenkeep provision idp
xenkeep provision oidc
xenkeep vm create app01
xenkeep status
```

`infra` membuat host infrastruktur melalui Xen Orchestra dan menginisialisasi OpenBao, DNS, PKI, SSH CA, serta AppRole. `idp` menginstal Keycloak dan PostgreSQL. `oidc` mengonfigurasi klien OpenBao, XO, dan Grafana. `vm create` membuat dan mendaftarkan guest beban kerja melalui cloud-init.

`xenkeep status` mencetak laporan JSON. Periksa setiap sumber daya wajib dalam `resources`; `Ready` berarti VM berjalan dan catatan DNS yang dimilikinya mengarah ke VM yang diharapkan. Status `Degraded` atau `Pending` menyebabkan perintah keluar dengan kode bukan nol setelah laporan dicetak. Beban kerja yang dinonaktifkan tidak dianggap wajib.

## Konfirmasikan penerimaan materi pemulihan

`provision infra` menghasilkan bagian kunci pemulihan yang dienkripsi dengan age untuk lima pemegang, ditambah pemegang token root terpisah. `--acknowledge-custody` mengonfirmasi bahwa keenam pemegang telah menerima keluaran terenkripsi mereka. Tidak ada yang ditulis sebagai teks biasa. Simpan keluaran terenkripsi di lokasi penyimpanan yang dikonfigurasi dan pastikan para pemegang tetap independen.

## Cadangkan dan pulihkan

- `xenkeep backup --confirm-quiescent` membuat pasangan snapshot OpenBao Raft dan cadangan PostgreSQL yang dienkripsi dengan age. Pastikan aktivitas penulisan identitas dan kredensial telah dihentikan sementara sebelum menjalankannya.
- `xenkeep backup --dry-run` mencetak identitas penerapan target tanpa membuat cadangan.
- `xenkeep restore MANIFEST --target-deployment ID --confirm-empty-target` memulihkan ke penerapan yang telah dipastikan kosong. Berikan identitas dekripsi melalui `--stdin` atau `--fd`, jangan melalui argumen baris perintah.

Simpan manifes bersama pasangan berkas cadangannya. Uji prosedur pemulihan pada target lab kosong sebelum mengandalkan rencana pemulihan.

## Kelola akses

| Perintah | Hasil |
| --- | --- |
| `xenkeep kc user create NAME --group GROUP` | Rekonsiliasi pengguna Keycloak ke dalam grup yang dikonfigurasi. |
| `xenkeep kc user list` | Tampilkan pengguna beserta keanggotaan grup mereka. |
| `xenkeep reconcile-access` | Rekonsiliasi sumber daya akses dan identitas yang dikonfigurasi. |
| `xenkeep ssh NAME` | Dapatkan sertifikat SSH bertanda tangan dan hubungkan ke VM beban kerja. |
| `xenkeep vm enroll NAME` | Rotasi SecretID AppRole persisten milik guest setelah login pengganti berhasil. |
| `xenkeep vm destroy NAME --purge-secrets` | Hapus VM beserta rahasianya. |

Opsi `--purge-secrets` bersifat destruktif. Pastikan VM dan rahasianya tidak lagi diperlukan sebelum menggunakannya.
