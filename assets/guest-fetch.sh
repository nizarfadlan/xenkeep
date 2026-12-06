#!/bin/sh
# Installs the pinned xenkeep-guest before any xenkeep binary exists; idempotent. Args: VERSION URL SHA256
set -eu
umask 022
[ "$#" -eq 3 ] || { echo "usage: xenkeep-guest-fetch VERSION URL SHA256" >&2; exit 2; }
version=$1 url=$2 sha=$3
case "$(uname -m)" in
  x86_64) target=x86_64-unknown-linux-musl ;;
  aarch64) target=aarch64-unknown-linux-musl ;;
  *) echo "unsupported machine" >&2; exit 1 ;;
esac
case "$url" in
  https://github.com/nizarfadlan/xenkeep/releases/download/guest-v*/xenkeep-guest-*-"$target".tar.gz) ;;
  *) echo "unapproved xenkeep-guest artifact" >&2; exit 1 ;;
esac
dest=/opt/xenkeep/xenkeep-guest-$version
if [ -f "$dest/.artifact-sha256" ]; then
  [ "$(cat "$dest/.artifact-sha256")" = "$sha" ] || { echo "conflicting xenkeep-guest installation" >&2; exit 1; }
else
  work=$(mktemp -d /run/xenkeep-guest-fetch.XXXXXX)
  trap 'rm -rf "$work"' EXIT
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-time 300 --max-filesize 134217728 -o "$work/a.tar.gz" "$url"
  echo "$sha  $work/a.tar.gz" | sha256sum -c - >/dev/null
  mkdir "$work/t"
  tar -xzf "$work/a.tar.gz" -C "$work/t" --no-same-owner xenkeep-guest
  install -d -m 0755 /opt/xenkeep "$dest"
  install -m 0755 "$work/t/xenkeep-guest" "$dest/xenkeep-guest"
  printf '%s' "$sha" > "$dest/.artifact-sha256"
fi
ln -sfn "xenkeep-guest-$version" /opt/xenkeep/.xenkeep-guest-current
mv -T /opt/xenkeep/.xenkeep-guest-current /opt/xenkeep/xenkeep-guest
