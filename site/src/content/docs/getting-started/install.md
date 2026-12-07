---
title: Install xenkeep
description: Install the xenkeep CLI with the release script, a verified archive, or Cargo.
---

The `xenkeep` CLI runs on the operator’s Linux or macOS machine. The separate `xenkeep-guest` binary is installed by cloud-init on provisioned guests; it is pinned in `versions.lock.yaml` and should not be installed by hand.

On Linux, the CLI requires the D-Bus runtime library `libdbus-1.so.3` for its Secret Service keychain backend. On Debian 13, install it before running `xenkeep` with `sudo apt install libdbus-1-3`. The installer installs only the CLI binary; it does not install system packages.

## Use the install script

The script detects Linux or macOS on x86_64 or aarch64, downloads the latest CLI release, checks its SHA-256 file, and installs to `/usr/local/bin` by default. It uses `sudo` only when needed.

```sh
curl -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh
```

Choose a specific release with `XENKEEP_VERSION`, or use a user-writable directory with `XENKEEP_INSTALL_DIR`:

```sh
XENKEEP_VERSION=v0.1.0
XENKEEP_INSTALL_DIR="$HOME/.local/bin"
export XENKEEP_VERSION XENKEEP_INSTALL_DIR
curl -fsSL https://xenkeep.nizarfadlan.dev/install.sh | sh
```

The script checks the archive against the checksum published beside it. That checksum is not an independent signature. For a stronger trust check, verify the cosign bundle and GitHub build provenance as described in [Verify releases](/reference/verifying-releases/).

## Download a release archive

Choose the archive for your operating system and architecture from [GitHub Releases](https://github.com/nizarfadlan/xenkeep/releases). Each archive includes `xenkeep`, `LICENSE`, `README.md`, and `config.example.yaml`.

Example for Linux x86_64:

```sh
tag=v0.1.0
target=x86_64-unknown-linux-gnu
archive="xenkeep-${tag}-${target}.tar.gz"
release_dir=$(mktemp -d)
gh release download "$tag" --repo nizarfadlan/xenkeep --dir "$release_dir"

# The checksum file names the archive relative to the release directory.
(cd "$release_dir" && shasum -a 256 -c "$archive.sha256")
tar -xzf "$release_dir/$archive" -C "$release_dir" xenkeep config.example.yaml
sudo install -m 0755 "$release_dir/xenkeep" /usr/local/bin/xenkeep
cp "$release_dir/config.example.yaml" ./config.example.yaml
```

Use `sha256sum -c` instead of `shasum -a 256 -c` on systems without `shasum`. Remove the temporary directory when you have finished inspecting the files. Verify the archive signature and provenance before installing it if your deployment policy requires independent verification.

## Build from the repository

With the stable Rust toolchain installed, run:

```sh
cargo install --git https://github.com/nizarfadlan/xenkeep xenkeep-cli
```

This builds from the repository’s default branch. Use a tagged release archive when you need a published, versioned artifact.

## Check the installation

```sh
xenkeep version
```

The output includes the CLI version and the state of the embedded artifact lock. Continue with the [single-host quick start](/getting-started/quickstart/).