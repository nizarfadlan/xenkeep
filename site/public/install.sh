#!/bin/sh
set -eu

os=$(uname -s)
arch=$(uname -m)
case "$os:$arch" in
  Linux:x86_64) target=x86_64-unknown-linux-gnu ;;
  Linux:aarch64|Linux:arm64) target=aarch64-unknown-linux-gnu ;;
  Darwin:x86_64) target=x86_64-apple-darwin ;;
  Darwin:arm64) target=aarch64-apple-darwin ;;
  *) echo "unsupported platform" >&2; exit 1 ;;
esac

tag=${XENKEEP_VERSION:-}
if [ -z "$tag" ]; then
  latest_url=$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/nizarfadlan/xenkeep/releases/latest)
  tag=${latest_url##*/}
fi

case "$tag" in
  v[0-9]*) ;;
  *) echo "invalid release tag" >&2; exit 1 ;;
esac
case "$tag" in
  *[!A-Za-z0-9.+-]*) echo "invalid release tag" >&2; exit 1 ;;
esac

archive="xenkeep-${tag}-${target}.tar.gz"
work=$(mktemp -d "${TMPDIR:-/tmp}/xenkeep-install.XXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM

release_url="https://github.com/nizarfadlan/xenkeep/releases/download/${tag}"
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-time 300 -o "$work/$archive" "$release_url/$archive"
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-time 60 -o "$work/$archive.sha256" "$release_url/$archive.sha256"

expected=$(awk 'NR == 1 { print $1; exit }' "$work/$archive.sha256")
case "$expected" in
  ''|*[!0-9a-fA-F]*) echo "checksum mismatch" >&2; exit 1 ;;
esac
[ "${#expected}" -eq 64 ] || { echo "checksum mismatch" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$work/$archive" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$work/$archive" | awk '{ print $1 }')
else
  echo "no SHA-256 utility found" >&2
  exit 1
fi
[ "$actual" = "$expected" ] || { echo "checksum mismatch" >&2; exit 1; }

tar -xzf "$work/$archive" -C "$work" xenkeep
install_dir=${XENKEEP_INSTALL_DIR:-/usr/local/bin}
if mkdir -p "$install_dir" 2>/dev/null && [ -w "$install_dir" ]; then
  install -m 0755 "$work/xenkeep" "$install_dir/xenkeep"
else
  command -v sudo >/dev/null 2>&1 || { echo "install directory is not writable; set XENKEEP_INSTALL_DIR or install sudo" >&2; exit 1; }
  sudo mkdir -p "$install_dir"
  sudo install -m 0755 "$work/xenkeep" "$install_dir/xenkeep"
fi

printf 'xenkeep %s installed to %s\n' "$tag" "$install_dir"
printf 'Verify signatures and build provenance: https://xenkeep.nizarfadlan.dev/reference/verifying-releases/\n'