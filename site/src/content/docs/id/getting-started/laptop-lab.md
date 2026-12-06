---
title: Uji xenkeep dari laptop
description: Jalankan pemeriksaan smoke guest di Docker atau buat lab XCP-ng bersarang pada Mac Intel.
---

:::caution[Lab komunitas, belum diverifikasi di CI]
Penyiapan XCP-ng bersarang di bawah ini merupakan panduan lab komunitas, bukan konfigurasi yang telah diverifikasi di CI. Panduan ini bergantung pada virtualisasi bersarang dan proses instalasi Xen Orchestra saat ini. Gunakan VM dan penyimpanan sekali pakai.
:::

## Jalankan pemeriksaan smoke guest di Docker

Skrip repositori melakukan build biner guest yang ditautkan secara statis dan menguji jalur baris perintah serta pengelolaan berkasnya di dalam Docker. Dari salinan kerja xenkeep, jalankan:

```sh
scripts/guest-smoke.sh linux/amd64
scripts/guest-smoke.sh linux/arm64
```

Docker Desktop harus dapat menjalankan platform yang dipilih. Pengujian ARM64 menggunakan emulasi pada Mac Intel; pengujian ini memvalidasi biner guest di dalam container tersebut, bukan pada host XCP-ng ARM.

## Buat lab XCP-ng bersarang pada Mac Intel

Cara ini digunakan untuk mencoba seluruh alur penyediaan VM melalui XO. Cara ini tidak menjadikan host sebagai sistem XCP-ng ARM; XCP-ng 8.3 menggunakan x86_64, dan penerapan guest ARM sungguhan menunggu ketersediaan umum XCP-ng ARM.

1. Di VMware Fusion, buat VM bertipe **Other Linux 6.x 64-bit**, dengan 4 vCPU, RAM 16 GB, dan disk 200 GB. Aktifkan **Enable hypervisor applications in this virtual machine** agar virtualisasi bersarang tersedia.
2. Instal [ISO XCP-ng 8.3](https://xcp-ng.org/) pada VM tersebut. Gunakan hanya untuk lab; kinerja virtualisasi bersarang lebih rendah daripada pada perangkat keras langsung.
3. Buat VM Debian terpisah untuk Xen Orchestra dan gunakan [Xen Orchestra Installer Updater](https://github.com/ronivay/XenOrchestraInstallerUpdater) dari komunitas untuk memasang XO dari sumber. Ikuti petunjuk terbaru proyek tersebut dan tinjau skrip sebelum menjalankannya.
4. Unduh image Debian 13 `genericcloud` amd64 dari [direktori image cloud Debian](https://cloud.debian.org/images/cloud/trixie/latest/). Konversikan image ke VMDK:

   ```sh
   qemu-img convert -O vmdk debian-13-genericcloud-amd64.qcow2 debian13.vmdk
   ```

5. Di XO, gunakan **Import → Disk** untuk mengimpor VMDK. Buat VM darinya dan konfigurasikan guest sebagai templat cloud-init. Kontrol impor dan templat yang tersedia dapat berbeda menurut rilis XO.
6. Arahkan `config.yaml` ke ID pool, jaringan, repositori penyimpanan, dan templat yang ditampilkan XO. Ikuti [panduan mulai cepat satu host](/id/getting-started/quickstart/) dengan kredensial dan penerima age khusus pengujian.

Panduan ini membutuhkan memori dan disk yang cukup untuk menjalankan XCP-ng, XO, dan semua guest yang dibuat secara bersamaan. Matikan guest yang tidak digunakan di antara tahap-tahap penyiapan.
