//! Validated access to platform-aware component pins embedded in the CLI.
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use url::Url;

use crate::{Error, Result};

/// Absolute path to the installed xenkeep-guest binary on managed VMs.
pub const GUEST_BIN: &str = "/opt/xenkeep/xenkeep-guest/xenkeep-guest";

static LOCK: LazyLock<std::result::Result<Value, ()>> = LazyLock::new(|| {
    serde_yaml::from_str(include_str!("../../../versions.lock.yaml")).map_err(|_| ())
});

/// A supported Linux target for artifacts selected from `versions.lock.yaml`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum Platform {
    /// x86-64 Linux artifacts.
    #[default]
    #[serde(rename = "linux-amd64")]
    LinuxAmd64,
    /// ARM64 Linux artifacts.
    #[serde(rename = "linux-arm64")]
    LinuxArm64,
}

impl Platform {
    /// Platform key used by the component lock.
    pub const fn key(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "linux-amd64",
            Self::LinuxArm64 => "linux-arm64",
        }
    }
    /// Rust target triple used by the guest release.
    pub const fn guest_target(self) -> &'static str {
        match self {
            Self::LinuxAmd64 => "x86_64-unknown-linux-musl",
            Self::LinuxArm64 => "aarch64-unknown-linux-musl",
        }
    }
}

/// A validated URL and SHA-256 checksum for a pinned component archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// Official HTTPS download URL.
    pub url: String,
    /// 64-character hexadecimal SHA-256 digest.
    pub sha256: String,
}

fn lock() -> Result<&'static Value> {
    let lock = match &*LOCK {
        Ok(lock) => lock,
        Err(()) => return Err(Error::InvalidConfig("invalid component lock".into())),
    };
    if lock.get("format").and_then(Value::as_u64) != Some(2)
        || lock.get("status").and_then(Value::as_str) != Some("resolved")
    {
        return Err(Error::InvalidConfig("unsupported component lock".into()));
    }
    Ok(lock)
}

fn component(name: &str) -> Result<&'static Value> {
    lock()?
        .get("components")
        .and_then(|components| components.get(name))
        .ok_or_else(|| Error::UnsupportedCapability(format!("pinned component {name}")))
}

/// Return the pinned version string for a component.
pub fn version(name: &str) -> Result<String> {
    component(name)?
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| Error::UnsupportedCapability(format!("pinned version for {name}")))
}

fn approved_url(value: &str) -> bool {
    Url::parse(value).is_ok_and(|url| url.scheme() == "https")
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Return a component artifact for `platform`, falling back to a platform-independent `any` pin.
pub fn artifact(name: &str, platform: Platform) -> Result<Artifact> {
    let artifacts = component(name)?.get("artifacts");
    let pin = artifacts
        .and_then(|artifacts| artifacts.get(platform.key()))
        .or_else(|| artifacts.and_then(|artifacts| artifacts.get("any")))
        .ok_or_else(|| {
            Error::UnsupportedCapability(format!("pinned {name} artifact for {}", platform.key()))
        })?;
    let url = pin
        .get("url")
        .and_then(Value::as_str)
        .filter(|url| approved_url(url))
        .map(str::to_owned)
        .ok_or_else(|| {
            Error::UnsupportedCapability(format!("pinned {name} artifact for {}", platform.key()))
        })?;
    let sha256 = pin
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|digest| valid_sha256(digest))
        .map(str::to_owned)
        .ok_or_else(|| {
            Error::UnsupportedCapability(format!("pinned {name} artifact for {}", platform.key()))
        })?;
    Ok(Artifact { url, sha256 })
}

/// Build the cloud-init command that installs the pinned guest binary for `platform`.
pub fn guest_fetch_runcmd(platform: Platform) -> Result<Vec<String>> {
    let version = version("xenkeep-guest")?;
    let artifact = artifact("xenkeep-guest", platform)?;
    Ok(vec![
        "/bin/sh".into(),
        "/usr/local/libexec/xenkeep-guest-fetch".into(),
        version,
        artifact.url,
        artifact.sha256,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_platform_artifact_and_any_fallback() {
        let arm = artifact("openbao", Platform::LinuxArm64).unwrap();
        assert!(arm.url.ends_with("openbao_2.7.3_linux_arm64.tar.gz"));
        assert_eq!(
            arm.sha256,
            "b505b07af4206fdf0e81b747fcb7e9e63f2c2b05e26ead973cce62d0ed07d0e0"
        );

        for platform in [Platform::LinuxAmd64, Platform::LinuxArm64] {
            let any = artifact("keycloak", platform).unwrap();
            assert_eq!(
                any.url,
                "https://github.com/keycloak/keycloak/releases/download/26.8.2/keycloak-26.8.2.tar.gz"
            );
        }
        assert_eq!(
            Platform::LinuxAmd64.guest_target(),
            "x86_64-unknown-linux-musl"
        );
        assert_eq!(
            Platform::LinuxArm64.guest_target(),
            "aarch64-unknown-linux-musl"
        );
    }

    #[test]
    fn returns_version_and_rejects_components_without_artifacts() {
        assert_eq!(version("java21").unwrap(), "21.0.13.1+2");
        assert!(matches!(
            artifact("vault-test", Platform::LinuxAmd64),
            Err(Error::UnsupportedCapability(_))
        ));
    }

    #[test]
    fn guest_fetch_command_uses_configured_arm64_archive() {
        let xo: crate::config::XoConfig = serde_yaml::from_str(
            "url: https://xo.example.invalid\ntoken_path: secret/xenkeep/xo/api\npool: pool\ntemplate: template\nnetwork: network\nsr: sr\nplatform: linux-arm64\n",
        )
        .unwrap();
        let command = guest_fetch_runcmd(xo.platform).unwrap();
        assert_eq!(command[0], "/bin/sh");
        assert_eq!(command[1], "/usr/local/libexec/xenkeep-guest-fetch");
        assert!(command[3].ends_with("-aarch64-unknown-linux-musl.tar.gz"));
    }

    #[test]
    fn xo_platform_defaults_to_linux_amd64() {
        let xo: crate::config::XoConfig = serde_yaml::from_str(
            "url: https://xo.example.invalid\ntoken_path: secret/xenkeep/xo/api\npool: pool\ntemplate: template\nnetwork: network\nsr: sr\n",
        )
        .unwrap();
        assert_eq!(xo.platform, Platform::LinuxAmd64);
    }
}
