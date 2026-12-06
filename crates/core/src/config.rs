use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::{Component, Path, PathBuf},
};

use crate::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Enablement {
    #[default]
    Enabled,
    None,
}

impl Enablement {
    pub fn is_enabled(self) -> bool {
        self == Self::Enabled
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct StagesConfig {
    pub infra: Enablement,
    pub idp: Enablement,
    pub oidc: Enablement,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub versions: BTreeMap<String, String>,
    pub xo: XoConfig,
    pub dns: DnsConfig,
    pub secrets: SecretsConfig,
    #[serde(default)]
    pub keycloak: KeycloakConfig,
    pub profiles: BTreeMap<String, Profile>,
    #[serde(default)]
    pub vms: Vec<VmConfig>,
    #[serde(default)]
    pub stages: StagesConfig,
    #[serde(default)]
    pub management: ManagementConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub infra: HostConfig,
    #[serde(default)]
    pub observability: HostConfig,
    #[serde(default)]
    pub backup: BackupConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XoConfig {
    pub url: String,
    #[serde(default)]
    pub platform: crate::pins::Platform,
    // A backend/keychain reference, never a local plaintext token file.
    pub token_path: String,
    pub pool: String,
    pub template: String,
    pub network: String,
    pub sr: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default = "default_zone")]
    pub zone: String,
    pub cidr: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_hosts_file")]
    pub hosts_file: PathBuf,
    #[serde(default)]
    pub gateway: Option<IpAddr>,
    #[serde(default)]
    pub resolver: Option<IpAddr>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManagementConfig {
    pub user: String,
    pub identity_ref: String,
    pub known_hosts: PathBuf,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    pub ca_bundle: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostConfig {
    pub host: String,
    pub public_host: String,
    pub address: Option<IpAddr>,
    pub profile: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeycloakConfig {
    pub host: String,
    pub public_host: String,
    pub address: Option<IpAddr>,
    pub profile: String,
    pub realm: String,
    pub groups: Vec<String>,
}

impl Default for KeycloakConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            public_host: String::new(),
            address: None,
            profile: String::new(),
            realm: "infra".into(),
            groups: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SecretsKind {
    #[default]
    Openbao,
    Vault,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UnsealMode {
    #[default]
    Manual,
    Transit,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    #[serde(default)]
    pub kind: SecretsKind,
    pub addr: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_kv_mount")]
    pub kv_mount: String,
    #[serde(default = "default_kv_prefix")]
    pub kv_prefix: String,
    #[serde(default)]
    pub unseal: UnsealMode,
    #[serde(default)]
    pub recovery: RecoveryConfig,
    #[serde(default)]
    pub raft: RaftConfig,
    #[serde(default)]
    pub transit: Option<TransitConfig>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecoveryConfig {
    pub age_recipients: Vec<String>,
    pub root_token_age_recipient: Option<String>,
    pub output: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RaftConfig {
    pub members: Vec<RaftMember>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RaftMember {
    pub host: String,
    pub address: IpAddr,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransitConfig {
    pub addr: String,
    pub mount: String,
    pub key: String,
    pub token_ref: String,
    #[serde(default)]
    pub ca_bundle: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackupConfig {
    pub directory: Option<PathBuf>,
    pub recipients: Vec<String>,
    pub retain_count: usize,
}
impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            directory: None,
            recipients: Vec::new(),
            retain_count: 7,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub vcpu: u32,
    pub memory_gb: u64,
    pub disk_gb: u64,
}
impl Profile {
    pub fn memory_bytes(&self) -> Result<u64> {
        gb_to_bytes(self.memory_gb)
    }
    pub fn disk_bytes(&self) -> Result<u64> {
        gb_to_bytes(self.disk_gb)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmConfig {
    pub name: String,
    pub profile: String,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub ssh_principals: Vec<String>,
    #[serde(default)]
    pub reload: Option<String>,
    #[serde(default)]
    pub enabled: Enablement,
}

impl Config {
    /// Loads and validates a YAML document without consulting credentials or the network.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|_| invalid("cannot read configuration file"))?;
        // Parser diagnostics can quote supplied credentials. Only location is safe to expose.
        let mut config: Self =
            serde_yaml::from_slice(&bytes).map_err(|error| match error.location() {
                Some(location) => invalid(format!(
                    "invalid YAML configuration at line {}, column {}",
                    location.line(),
                    location.column()
                )),
                None => invalid("invalid YAML configuration"),
            })?;
        if config.dns.host.is_empty() {
            config.dns.host.clone_from(&config.infra.host);
        }
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        endpoint(&self.xo.url, true)?;
        reference(&self.xo.token_path)?;
        let token_path = crate::access::path(self, &self.xo.token_path).path;
        let token_suffix = token_path
            .strip_prefix(&format!("{}/", self.secrets.kv_prefix))
            .unwrap_or("");
        let valid_login = token_suffix
            .strip_prefix("login/")
            .is_some_and(|name| label(name).is_ok());
        if token_suffix != "xo/api" && !valid_login {
            return Err(invalid(
                "xo.token_path must be <kv_mount>/<kv_prefix>/xo/api or …/login/<name>",
            ));
        }
        for value in [
            &self.xo.pool,
            &self.xo.template,
            &self.xo.network,
            &self.xo.sr,
        ] {
            text(value)?;
        }
        hostname(&self.dns.zone)?;
        let cidr: ipnet::IpNet = self
            .dns
            .cidr
            .parse()
            .map_err(|_| invalid("dns.cidr must be a valid CIDR"))?;
        let resolver = self
            .dns
            .resolver
            .ok_or_else(|| invalid("dns.resolver is required"))?;
        usable_address(resolver)?;
        if (self.stages.infra.is_enabled() || self.stages.idp.is_enabled())
            && self.dns.gateway.is_none()
        {
            return Err(invalid(
                "dns.gateway is required for static management addresses",
            ));
        }
        if let Some(gateway) = self.dns.gateway {
            usable_address(gateway)?;
            if !cidr.contains(&gateway) {
                return Err(invalid("dns.gateway must be inside dns.cidr"));
            }
        }
        safe_path(&self.dns.hosts_file)?;
        endpoint(&self.secrets.addr, false)?;
        segments(&self.secrets.kv_mount)?;
        segments(&self.secrets.kv_prefix)?;
        label(&self.keycloak.realm)?;
        let mut groups = BTreeSet::new();
        for group in &self.keycloak.groups {
            label(group)?;
            if !groups.insert(group) {
                return Err(invalid("duplicate Keycloak group"));
            }
        }
        for (name, profile) in &self.profiles {
            label(name)?;
            if profile.vcpu == 0 {
                return Err(invalid("profile vcpu must be positive"));
            }
            profile.memory_bytes()?;
            profile.disk_bytes()?;
        }
        if self.profiles.is_empty() {
            return Err(invalid("at least one profile is required"));
        }
        let deploy = self.stages.infra.is_enabled()
            || self.stages.idp.is_enabled()
            || self.vms.iter().any(|vm| vm.enabled.is_enabled());
        if deploy {
            label(&self.management.user)?;
            reference(&self.management.identity_ref)?;
            safe_path(&self.management.known_hosts)?;
        } else {
            if !self.management.user.is_empty() {
                label(&self.management.user)?;
            }
            if !self.management.identity_ref.is_empty() {
                reference(&self.management.identity_ref)?;
            }
            if !self.management.known_hosts.as_os_str().is_empty() {
                safe_path(&self.management.known_hosts)?;
            }
        }
        if !self.infra.public_host.is_empty() {
            return Err(invalid(
                "public_host is supported only for keycloak and observability",
            ));
        }
        let mut names = BTreeSet::new();
        let mut addresses = BTreeMap::new();
        for (host, address, profile, required) in [
            (
                &self.infra.host,
                self.infra.address,
                &self.infra.profile,
                self.stages.infra.is_enabled(),
            ),
            (
                &self.keycloak.host,
                self.keycloak.address,
                &self.keycloak.profile,
                self.stages.idp.is_enabled(),
            ),
            (
                &self.observability.host,
                self.observability.address,
                &self.observability.profile,
                self.stages.idp.is_enabled(),
            ),
        ] {
            if required || !host.is_empty() {
                label(host)?;
                if host.len() + 1 + self.dns.zone.len() > 253 {
                    return Err(invalid(
                        "management fully qualified name exceeds DNS length limit",
                    ));
                }
                if !names.insert(host.as_str()) {
                    return Err(invalid("duplicate management host"));
                }
                self.profile(profile)?;
                let ip = address.ok_or_else(|| invalid("management host address is required"))?;
                register_address(&mut addresses, host, ip, &cidr)?;
            } else if address.is_some() || !profile.is_empty() {
                return Err(invalid("address/profile requires a management host"));
            }
        }
        let dns_host = if self.dns.host.is_empty() {
            &self.infra.host
        } else {
            &self.dns.host
        };
        label(dns_host)?;
        if !names.contains(dns_host.as_str()) {
            return Err(invalid("dns.host must name a configured management host"));
        }
        if !self.secrets.host.is_empty() {
            label(&self.secrets.host)?;
            if !names.contains(self.secrets.host.as_str()) {
                return Err(invalid(
                    "secrets.host must name a configured management host",
                ));
            }
        }
        for member in &self.secrets.raft.members {
            label(&member.host)?;
            if member.host.len() + 1 + self.dns.zone.len() > 253 {
                return Err(invalid(
                    "Raft fully qualified name exceeds DNS length limit",
                ));
            }
            if names.contains(member.host.as_str()) {
                if addresses.get(&member.address).copied() != Some(member.host.as_str()) {
                    return Err(invalid("Raft host address conflicts with management host"));
                }
            } else {
                names.insert(member.host.as_str());
                register_address(&mut addresses, &member.host, member.address, &cidr)?;
            }
        }
        let mut raft_names = BTreeSet::new();
        for member in &self.secrets.raft.members {
            if !raft_names.insert(&member.host) {
                return Err(invalid("duplicate Raft member"));
            }
        }
        if !self.secrets.raft.members.is_empty() {
            if self.secrets.raft.members.len() != 3 {
                return Err(invalid(
                    "Raft members must be empty or contain exactly three members",
                ));
            }
            if self.secrets.unseal != UnsealMode::Transit {
                return Err(invalid("three-node Raft requires secrets.unseal: transit"));
            }
            if self.secrets.host.is_empty() {
                return Err(invalid("three-node Raft requires a managed secrets.host"));
            }
            let primary_members: Vec<_> = self
                .secrets
                .raft
                .members
                .iter()
                .filter(|member| member.host == self.secrets.host)
                .collect();
            if primary_members.len() != 1 || Some(primary_members[0].address) != self.infra.address
            {
                return Err(invalid(
                    "Raft members must include secrets.host at infra.address",
                ));
            }
        }
        if self
            .dns
            .gateway
            .is_some_and(|gateway| addresses.contains_key(&gateway))
        {
            return Err(invalid(
                "dns.gateway must differ from every management host address",
            ));
        }
        for vm in &self.vms {
            if vm.name.len() + 1 + self.dns.zone.len() > 253 {
                return Err(invalid("VM fully qualified name exceeds DNS length limit"));
            }
            label(&vm.name)?;
            if !names.insert(vm.name.as_str()) {
                return Err(invalid("duplicate VM or management host name"));
            }
            self.profile(&vm.profile)?;
            for secret in &vm.secrets {
                label(secret)?;
            }
            for principal in &vm.ssh_principals {
                label(principal)?;
            }
            if let Some(unit) = &vm.reload {
                service_unit(unit)?;
            }
        }
        for (public_host, host) in [
            (&self.keycloak.public_host, &self.keycloak.host),
            (&self.observability.public_host, &self.observability.host),
        ] {
            if public_host.is_empty() {
                continue;
            }
            label(public_host)?;
            if public_host.len() + 1 + self.dns.zone.len() > 253 {
                return Err(invalid(
                    "public fully qualified name exceeds DNS length limit",
                ));
            }
            if host.is_empty() {
                return Err(invalid("public_host requires its management host"));
            }
            if !names.insert(public_host.as_str()) {
                return Err(invalid(
                    "public_host collides with a management host, VM name or other public_host",
                ));
            }
        }
        if self.backup.retain_count == 0 {
            return Err(invalid("backup.retain_count must be positive"));
        }
        for recipient in &self.backup.recipients {
            text(recipient)?;
        }
        if let Some(path) = &self.backup.directory {
            safe_path(path)?;
        }
        if let Some(path) = &self.tls.ca_bundle {
            safe_path(path)?;
        }
        let recovery = &self.secrets.recovery;
        if !recovery.age_recipients.is_empty()
            || recovery.root_token_age_recipient.is_some()
            || recovery.output.is_some()
        {
            if recovery.age_recipients.len() != 5
                || recovery.root_token_age_recipient.is_none()
                || recovery.output.is_none()
            {
                return Err(invalid(
                    "recovery requires five age share recipients, a distinct root-token age recipient and an output path",
                ));
            }
            for recipient in recovery
                .age_recipients
                .iter()
                .chain(recovery.root_token_age_recipient.iter())
            {
                recipient
                    .parse::<age::x25519::Recipient>()
                    .map_err(|_| invalid("invalid recovery age recipient"))?;
            }
            let unique: BTreeSet<_> = recovery
                .age_recipients
                .iter()
                .chain(recovery.root_token_age_recipient.iter())
                .collect();
            if unique.len() != 6 {
                return Err(invalid("recovery age recipients must be distinct"));
            }
            if let Some(output) = &recovery.output {
                safe_path(output)?;
            }
        }
        if self.secrets.unseal == UnsealMode::Transit && self.secrets.transit.is_none() {
            return Err(invalid("Transit unseal requires secrets.transit"));
        }
        if let Some(transit) = &self.secrets.transit {
            endpoint(&transit.addr, false)?;
            segments(&transit.mount)?;
            label(&transit.key)?;
            reference(&transit.token_ref)?;
            if let Some(path) = &transit.ca_bundle {
                safe_path(path)?;
            }
            let primary = endpoint(&self.secrets.addr, false)?;
            let external = endpoint(&transit.addr, false)?;
            if primary.host_str() == external.host_str()
                || external.host_str().is_some_and(|host| {
                    names.contains(host) || addresses.keys().any(|ip| ip.to_string() == host)
                })
            {
                return Err(invalid(
                    "Transit must be independent of the managed cluster",
                ));
            }
        }
        for (component, version) in &self.versions {
            label(component)?;
            let parts: Vec<_> = version.split('.').collect();
            if !(2..=3).contains(&parts.len())
                || parts
                    .iter()
                    .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(invalid("component versions must be exact numeric releases"));
            }
        }
        Ok(())
    }

    pub fn profile(&self, name: &str) -> Result<&Profile> {
        self.profiles
            .get(name)
            .ok_or_else(|| invalid("unknown resource profile"))
    }
}

pub fn gb_to_bytes(gb: u64) -> Result<u64> {
    if gb == 0 {
        return Err(invalid("resource GB values must be positive"));
    }
    gb.checked_mul(1024 * 1024 * 1024)
        .ok_or_else(|| invalid("resource GB value overflows bytes"))
}

fn invalid(message: impl Into<String>) -> Error {
    Error::InvalidConfig(message.into())
}
fn default_zone() -> String {
    "infra.internal".into()
}
fn default_hosts_file() -> PathBuf {
    "/etc/xenkeep/hosts".into()
}
fn default_kv_mount() -> String {
    "secret".into()
}
fn default_kv_prefix() -> String {
    "xenkeep".into()
}

fn label(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 63
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || value.starts_with('-')
        || value.ends_with('-')
    {
        return Err(invalid("expected a DNS-safe lowercase label"));
    }
    Ok(())
}

fn service_unit(value: &str) -> Result<()> {
    let first = value.as_bytes().first();
    if value.len() > 255
        || !value.ends_with(".service")
        || !first.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.@-".contains(&byte)
        })
    {
        return Err(invalid("vms[].reload must be a systemd .service unit name"));
    }
    Ok(())
}
fn hostname(value: &str) -> Result<()> {
    if value.len() > 253 {
        return Err(invalid("hostname is too long"));
    }
    for part in value.split('.') {
        label(part)?;
    }
    Ok(())
}
fn text(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(invalid("empty or control-bearing configuration value"));
    }
    Ok(())
}
fn reference(value: &str) -> Result<()> {
    text(value)?;
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.:/@".contains(&b))
        || value.split('/').any(|p| p == "..")
    {
        return Err(invalid("invalid credential reference"));
    }
    Ok(())
}
fn segments(value: &str) -> Result<()> {
    for part in value.split('/') {
        label(part)?;
    }
    Ok(())
}
fn safe_path(path: &Path) -> Result<()> {
    if path
        .to_str()
        .is_some_and(|value| value.split('/').any(|part| part == "." || part == ".."))
    {
        return Err(invalid("path must not contain traversal components"));
    }
    let value = path.to_str().ok_or_else(|| invalid("path must be UTF-8"))?;
    if !path.is_absolute()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        || path
            .components()
            .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
        || value.ends_with('/')
    {
        return Err(invalid(
            "path must be absolute without interpolation or traversal",
        ));
    }
    Ok(())
}
fn endpoint(value: &str, xo: bool) -> Result<url::Url> {
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
        || value.split_once("://").is_some_and(|(_, authority)| {
            authority
                .split('/')
                .next()
                .is_some_and(|host| host.contains('@'))
        })
    {
        return Err(invalid("unsafe service URL"));
    }
    let url = url::Url::parse(value).map_err(|_| invalid("invalid service URL"))?;
    if !(url.scheme() == "https" || xo && url.scheme() == "wss")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(invalid(
            "service URLs require TLS origins without userinfo, paths, queries or fragments",
        ));
    }
    Ok(url)
}
fn usable_address(ip: IpAddr) -> Result<()> {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return Err(invalid(
            "management and resolver addresses must be unicast, non-loopback addresses",
        ));
    }
    Ok(())
}
fn register_address<'a>(
    addresses: &mut BTreeMap<IpAddr, &'a str>,
    host: &'a str,
    ip: IpAddr,
    cidr: &ipnet::IpNet,
) -> Result<()> {
    if let (ipnet::IpNet::V4(network), IpAddr::V4(address)) = (cidr, ip)
        && network.prefix_len() < 31
        && (address == network.network() || address == network.broadcast())
    {
        return Err(invalid(
            "management address cannot be the subnet network or broadcast address",
        ));
    }
    usable_address(ip)?;
    if !cidr.contains(&ip) {
        return Err(invalid("management address is outside dns.cidr"));
    }
    if addresses.insert(ip, host).is_some() {
        return Err(invalid("duplicate management address across hosts"));
    }
    Ok(())
}
