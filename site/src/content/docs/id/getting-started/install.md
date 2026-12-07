---
title: Instal xenkeep
description: Instal CLI xenkeep dengan skrip rilis, arsip terverifikasi, atau Cargo.
---

CLI `xenkeep` berjalan pada mesin Linux atau macOS milik operator. Biner `xenkeep-guest` yang terpisah diinstal oleh cloud-init pada guest yang dibuat; versinya dikunci dalam `versions.lock.yaml` dan tidak boleh diinstal secara manual.

Pada Linux, CLI memerlukan library runtime D-Bus `libdbus-1.so.3` untuk backend keychain Secret Service. Di Debian 13, instal paket ini sebelum menjalankan `xenkeep`: `sudo apt install libdbus-1-3`. Skrip instalasi hanya memasang biner CLI, bukan paket sistem.

## Gunakan skrip instalasi

Skrip mendeteksi Linux atau macOS pada x86_64 atau aarch64, mengunduh rilis CLI terbaru, memeriksa berkas SHA-256-nya, dan secara bawaan menginstalnya ke `/usr/local/bin`. Skrip hanya menggunakan `sudo` bila diperlukan.

```sh
curl -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh
```

Pilih rilis tertentu dengan `XENKEEP_VERSION`, atau gunakan direktori yang dapat ditulis oleh pengguna dengan `XENKEEP_INSTALL_DIR`:

```sh
XENKEEP_VERSION=v0.1.0
XENKEEP_INSTALL_DIR="$HOME/.local/bin"
export XENKEEP_VERSION XENKEEP_INSTALL_DIR
curl -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh
```

Skrip memeriksa arsip berdasarkan checksum yang diterbitkan bersamanya. Checksum tersebut bukan tanda tangan independen. Untuk pemeriksaan kepercayaan yang lebih kuat, verifikasi bundel cosign dan bukti asal-usul build GitHub seperti dijelaskan dalam [Verifikasi rilis](/id/reference/verifying-releases/).

## Unduh arsip rilis

Pilih arsip untuk sistem operasi dan arsitektur Anda dari [GitHub Releases](https://github.com/nizarfadlan/xenkeep/releases). Setiap arsip menyertakan `xenkeep`, `LICENSE`, `README.md`, dan `config.example.yaml`.

Contoh untuk Linux x86_64:

```sh
tag=v0.1.0
target=x86_64-unknown-linux-gnu
archive="xenkeep-${tag}-${target}.tar.gz"
release_dir=$(mktemp -d)
gh release download "$tag" --repo nizarfadlan/xenkeep --dir "$release_dir"

# Berkas checksum mencantumkan nama arsip relatif terhadap direktori rilis.
(cd "$release_dir" && shasum -a 256 -c "$archive.sha256")
tar -xzf "$release_dir/$archive" -C "$release_dir" xenkeep config.example.yaml
sudo install -m 0755 "$release_dir/xenkeep" /usr/local/bin/xenkeep
cp "$release_dir/config.example.yaml" ./config.example.yaml
```

Gunakan `sha256sum -c` sebagai pengganti `shasum -a 256 -c` pada sistem tanpa `shasum`. Hapus direktori sementara setelah selesai memeriksa berkas. Verifikasi tanda tangan dan asal-usul arsip sebelum menginstalnya jika kebijakan penerapan Anda mewajibkan verifikasi independen.

## Build dari repositori

Dengan toolchain Rust stabil yang sudah terinstal, jalankan:

```sh
cargo install --git https://github.com/nizarfadlan/xenkeep xenkeep-cli
```

Perintah ini melakukan build dari cabang bawaan repositori. Gunakan arsip rilis bertag jika Anda membutuhkan artefak berversi yang telah diterbitkan.

## Periksa instalasi

```sh
xenkeep version
```

Keluarannya mencakup versi CLI dan status penguncian artefak yang tertanam. Lanjutkan ke [panduan mulai cepat satu host](/id/getting-started/quickstart/).
