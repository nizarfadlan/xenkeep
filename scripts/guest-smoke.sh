#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: scripts/guest-smoke.sh linux/amd64|linux/arm64" >&2
  exit 2
fi

platform=$1
case "$platform" in
  linux/amd64) target=x86_64-unknown-linux-musl ;;
  linux/arm64) target=aarch64-unknown-linux-musl ;;
  *) echo "unsupported platform: $platform" >&2; exit 2 ;;
esac

repo=$PWD
docker run --pull=always --rm --platform "$platform" -v "$repo:/src" -w /src \
  -e CARGO_TARGET_DIR=/src/target/smoke rust:1.100-trixie \
  bash -euo pipefail -c 'apt-get update && apt-get install -y musl-tools && rustup target add "$1" && cargo build --release --locked -p xenkeep-guest --target "$1"' _ "$target"

binary="$repo/target/smoke/$target/release/xenkeep-guest"
docker run --pull=always --rm --platform "$platform" -v "$binary:/usr/local/bin/xenkeep-guest:ro" \
  debian:trixie bash -euo pipefail -c '
    set +e
    xenkeep-guest bogus >/dev/null 2>&1
    status=$?
    set -e
    test "$status" -eq 2

    printf "127.0.0.1 localhost\\n" >/tmp/hosts
    common="--hosts-file /tmp/hosts --zone lab.internal --cidr 10.10.0.0/24"
    printf "%s" "{\"operation\":\"upsert\",\"expected\":null,\"desired\":{\"fqdn\":\"app01.lab.internal\",\"address\":\"10.10.0.20\",\"deployment\":\"lab\",\"vm_id\":\"vm-1\"}}" |
      xenkeep-guest dns-manager $common | grep -Fq "app01.lab.internal"
    printf "%s" "{\"operation\":\"get\",\"fqdn\":\"app01.lab.internal\"}" |
      xenkeep-guest dns-manager $common | grep -Fq "10.10.0.20"
    printf "%s" "{\"operation\":\"delete\",\"expected\":{\"fqdn\":\"app01.lab.internal\",\"address\":\"10.10.0.20\",\"deployment\":\"lab\",\"vm_id\":\"vm-1\"}}" |
      xenkeep-guest dns-manager $common >/dev/null
    result=$(printf "%s" "{\"operation\":\"get\",\"fqdn\":\"app01.lab.internal\"}" |
      xenkeep-guest dns-manager $common)
    test "$result" = "{\"record\":null}"
    grep -Fq "127.0.0.1 localhost" /tmp/hosts

    mkdir -p /etc/xenkeep
    : >/etc/xenkeep/access.yaml
    printf "#!/bin/sh\\nexit 0\\n" >/usr/local/bin/xenkeep
    chmod 0755 /usr/local/bin/xenkeep
    xenkeep-guest access-reconcile
    grep -Fq "xenkeep_access_reconcile_success 1" /var/lib/xenkeep/access-reconcile.prom

    if printf garbage | xenkeep-guest postgresql-recovery restore; then
      exit 1
    else
      status=$?
      test "$status" -eq 4
    fi
    if printf "{}" | xenkeep-guest openbao-install; then
      exit 1
    fi
    printf "guest smoke OK (%s)\\n" "$1"
  ' _ "$platform"
