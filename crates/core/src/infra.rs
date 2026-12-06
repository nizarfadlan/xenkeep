//! Management-SSH installation for managed OpenBao Raft nodes.
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Command, Stdio},
};

use crate::{
    Config, Error, Result, SecretValue,
    enrollment::{GuestPublicConfig, GuestService},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::{Host, Url};

const SERVICE: &str = "xenkeep";
const CA_ACCOUNT: &str = "openbao-ca";
const SERVER_ACCOUNT: &str = "openbao-server";

/// Load an independent Transit service token from the OS credential store.
pub fn load_transit_token(token_ref: &str) -> Result<SecretValue> {
    let entry = keyring::Entry::new(SERVICE, token_ref).map_err(|_| {
        Error::Forbidden("OS credential store unavailable for Transit token".into())
    })?;
    let token = entry.get_password().map_err(|_| {
        Error::Forbidden("Transit token missing from the OS credential store".into())
    })?;
    if token.is_empty() {
        return Err(Error::Forbidden(
            "Transit token is empty in the OS credential store".into(),
        ));
    }
    Ok(SecretValue::new(token.into_bytes()))
}

fn server_nodes(config: &Config) -> Result<Vec<(&str, IpAddr)>> {
    let address = config.infra.address.ok_or_else(|| {
        Error::InvalidConfig("infra.address is required for managed OpenBao".into())
    })?;
    let mut nodes = vec![(config.infra.host.as_str(), address)];
    nodes.extend(
        config
            .secrets
            .raft
            .members
            .iter()
            .filter(|member| member.host != config.infra.host)
            .map(|member| (member.host.as_str(), member.address)),
    );
    Ok(nodes)
}

fn server_account(config: &Config, host: &str) -> String {
    if host == config.infra.host {
        SERVER_ACCOUNT.into()
    } else {
        format!("openbao-server-{host}")
    }
}

pub struct SshOpenBaoInfrastructure {
    ssh_user_ca: String,
}

impl SshOpenBaoInfrastructure {
    pub fn new(ssh_user_ca: String) -> Self {
        Self { ssh_user_ca }
    }

    /// Returns configured XO trust plus the managed backend CA when it is in the OS keychain.
    pub fn tls_ca_bundle(config: &Config) -> Result<Option<Vec<u8>>> {
        let mut bundle = config
            .tls
            .ca_bundle
            .as_ref()
            .map(fs::read)
            .transpose()
            .map_err(|_| Error::Forbidden("configured TLS CA bundle is unavailable".into()))?
            .unwrap_or_default();
        if config.secrets.kind == crate::config::SecretsKind::Openbao
            && !config.secrets.host.is_empty()
            && let Some(ca) = read_material(config, CA_ACCOUNT)?
        {
            if !bundle.is_empty() && !bundle.ends_with(b"\n") {
                bundle.push(b'\n');
            }
            bundle.extend_from_slice(ca.certificate.as_bytes());
            if !bundle.ends_with(b"\n") {
                bundle.push(b'\n');
            }
        }
        Ok((!bundle.is_empty()).then_some(bundle))
    }

    /// Serialize non-secret recovery configuration and the managed TLS trust/custody records.
    /// Callers must encrypt both returned values before writing them outside memory.
    pub fn backup_material(config: &Config) -> Result<(SecretValue, SecretValue)> {
        let backend_config = serde_yaml::to_string(config)
            .map_err(|_| Error::InvalidConfig("cannot serialize recovery configuration".into()))?;
        let trust_bundle = Self::tls_ca_bundle(config)?.unwrap_or_default();
        let trust_bundle = String::from_utf8(trust_bundle)
            .map_err(|_| Error::InvalidConfig("TLS trust bundle must be UTF-8 PEM".into()))?;
        let (managed_ca, managed_server) = if config.secrets.kind
            == crate::config::SecretsKind::Openbao
            && !config.secrets.host.is_empty()
        {
            (
                read_material(config, CA_ACCOUNT)?,
                read_material(config, SERVER_ACCOUNT)?,
            )
        } else {
            (None, None)
        };
        let mut member_servers = serde_json::Map::new();
        if config.secrets.kind == crate::config::SecretsKind::Openbao
            && !config.secrets.host.is_empty()
        {
            for (host, _) in server_nodes(config)?.into_iter().skip(1) {
                let material = read_material(config, &server_account(config, host))?;
                member_servers.insert(host.into(), json!(material));
            }
        }
        let tls_material = serde_json::to_vec(&json!({
            "trust_bundle_pem": trust_bundle,
            "managed_ca": managed_ca,
            "managed_server": managed_server,
            "member_servers": member_servers,
        }))
        .map_err(|_| Error::Transport("cannot encode TLS recovery material".into()))?;
        Ok((
            SecretValue::new(backend_config.into_bytes()),
            SecretValue::new(tls_material),
        ))
    }

    fn endpoint(config: &Config) -> Result<(Url, String)> {
        let url = Url::parse(&config.secrets.addr)
            .map_err(|_| Error::InvalidConfig("invalid OpenBao endpoint".into()))?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port_or_known_default() != Some(8200)
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::InvalidConfig(
                "managed OpenBao requires an HTTPS endpoint on port 8200".into(),
            ));
        }
        let host = url
            .host()
            .ok_or_else(|| Error::InvalidConfig("OpenBao endpoint host is required".into()))?;
        let address = config.infra.address.ok_or_else(|| {
            Error::InvalidConfig("infra.address is required for managed OpenBao".into())
        })?;
        let dns_host = if config.dns.host.is_empty() {
            &config.infra.host
        } else {
            &config.dns.host
        };
        let fqdn = if dns_host.contains('.') {
            dns_host.clone()
        } else {
            format!("{dns_host}.{}", config.dns.zone)
        };
        match host {
            Host::Ipv4(ip) if IpAddr::V4(ip) == address => {}
            Host::Ipv6(ip) if IpAddr::V6(ip) == address => {}
            Host::Domain(name) if name.eq_ignore_ascii_case(&fqdn) => {}
            _ => {
                return Err(Error::InvalidConfig(
                    "OpenBao endpoint must use infra.address or its configured DNS name".into(),
                ));
            }
        }
        Ok((url, fqdn))
    }
    fn server_certificate_matches(
        server: &PemMaterial,
        ca: &PemMaterial,
        address: IpAddr,
        dns_names: &[String],
    ) -> Result<bool> {
        let dir = tempfile::tempdir()
            .map_err(|_| Error::Transport("cannot create private TLS workspace".into()))?;
        let cert = dir.path().join("server.crt");
        let ca_cert = dir.path().join("ca.crt");
        fs::write(&cert, &server.certificate)
            .map_err(|_| Error::Transport("cannot stage OpenBao certificate".into()))?;
        fs::write(&ca_cert, &ca.certificate)
            .map_err(|_| Error::Transport("cannot stage OpenBao CA".into()))?;
        let expires = Command::new("openssl")
            .args(["x509", "-checkend", "604800", "-noout", "-in"])
            .arg(&cert)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| {
                Error::UnsupportedCapability(
                    "OpenSSL is required for TLS certificate renewal".into(),
                )
            })?;
        if !expires.success() {
            return Ok(false);
        }
        let address = address.to_string();
        for (option, name) in std::iter::once(("-verify_ip", address.as_str())).chain(
            dns_names
                .iter()
                .map(|name| ("-verify_hostname", name.as_str())),
        ) {
            let valid = Command::new("openssl")
                .args(["verify", "-CAfile"])
                .arg(&ca_cert)
                .args([option, name])
                .arg(&cert)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|_| {
                    Error::UnsupportedCapability(
                        "OpenSSL is required for TLS certificate renewal".into(),
                    )
                })?;
            if !valid.success() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn agent_pin() -> Result<(String, String)> {
        let lock: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../../../versions.lock.yaml"))
                .map_err(|_| Error::InvalidConfig("invalid component lock".into()))?;
        let component = &lock["components"]["openbao"];
        let url = component["artifact"]
            .as_str()
            .ok_or_else(|| Error::UnsupportedCapability("pinned OpenBao agent archive".into()))?
            .to_owned();
        let digest = component["sha256"]
            .as_str()
            .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| Error::UnsupportedCapability("pinned OpenBao archive checksum".into()))?
            .to_owned();
        Ok((url, digest))
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PemMaterial {
    certificate: String,
    private_key: String,
    #[serde(default)]
    recovery_sha256: Option<String>,
}

fn keyring_entry(config: &Config, purpose: &str) -> Result<keyring::Entry> {
    let endpoint = Url::parse(&config.secrets.addr)
        .map_err(|_| Error::InvalidConfig("invalid OpenBao endpoint".into()))?;
    let account = format!("{purpose}:{}", endpoint.as_str().trim_end_matches('/'));
    keyring::Entry::new(SERVICE, &account).map_err(|_| {
        Error::Transport(
            "OS credential store unavailable; no TLS key file fallback is permitted".into(),
        )
    })
}

fn read_material(config: &Config, purpose: &str) -> Result<Option<PemMaterial>> {
    let entry = keyring_entry(config, purpose)?;
    match entry.get_password() {
        Ok(value) => serde_json::from_str(&value)
            .map(Some)
            .map_err(|_| Error::Transport("stored OpenBao TLS custody record is invalid".into())),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(_) => Err(Error::Transport(
            "OS credential store unavailable; unlock Keychain or Secret Service".into(),
        )),
    }
}

fn store_material(config: &Config, purpose: &str, material: &PemMaterial) -> Result<()> {
    let entry = keyring_entry(config, purpose)?;
    let value = serde_json::to_string(material)
        .map_err(|_| Error::Transport("cannot encode TLS custody record".into()))?;
    entry.set_password(&value).map_err(|_| {
        Error::Transport("cannot store TLS private key in the OS credential store".into())
    })?;
    if entry.get_password().ok().as_deref() != Some(value.as_str()) {
        return Err(Error::Transport(
            "TLS private key credential-store readback failed".into(),
        ));
    }
    Ok(())
}

fn run(command: &mut Command) -> Result<()> {
    let result = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| {
            Error::UnsupportedCapability("OpenSSL is required for TLS material generation".into())
        })?;
    if result.success() {
        Ok(())
    } else {
        Err(Error::Transport(
            "local TLS certificate generation failed".into(),
        ))
    }
}

fn make_ca() -> Result<PemMaterial> {
    let dir = tempfile::tempdir()
        .map_err(|_| Error::Transport("cannot create private TLS workspace".into()))?;
    let config = dir.path().join("ca.cnf");
    fs::write(&config, "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n[dn]\nCN=xenkeep-openbao-ca\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
        .map_err(|_| Error::Transport("cannot prepare TLS CA".into()))?;
    let key = dir.path().join("ca.key");
    let cert = dir.path().join("ca.crt");
    run(Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "3650",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .arg("-config")
        .arg(&config))?;
    let private_key = fs::read_to_string(key)
        .map_err(|_| Error::Transport("cannot read generated TLS CA key".into()))?;
    let certificate = fs::read_to_string(cert)
        .map_err(|_| Error::Transport("cannot read generated TLS CA certificate".into()))?;
    Ok(PemMaterial {
        certificate,
        private_key,
        recovery_sha256: None,
    })
}

fn recovery_path(config: &Config) -> Result<std::path::PathBuf> {
    let path = config.secrets.recovery.output.as_ref().ok_or_else(|| {
        Error::InvalidConfig("secrets.recovery.output is required to custody the OpenBao CA".into())
    })?;
    let mut recovery_path = path.as_os_str().to_owned();
    recovery_path.push(".openbao-ca.age");
    Ok(std::path::PathBuf::from(recovery_path))
}

fn persist_ca_recovery(config: &Config, ca: &PemMaterial) -> Result<String> {
    let recovery_path = recovery_path(config)?;
    if recovery_path.exists() {
        let metadata = fs::symlink_metadata(&recovery_path)
            .map_err(|_| Error::Conflict("OpenBao CA recovery package is unreadable".into()))?;
        if !metadata.file_type().is_file() {
            return Err(Error::Conflict(
                "OpenBao CA recovery output must be a regular file".into(),
            ));
        }
        let encrypted = fs::read(&recovery_path)
            .map_err(|_| Error::Conflict("OpenBao CA recovery package is unreadable".into()))?;
        return Ok(format!("{:x}", Sha256::digest(&encrypted)));
    }
    if config.secrets.recovery.age_recipients.len() != 5 {
        return Err(Error::InvalidConfig(
            "five TLS CA recovery age recipients are required".into(),
        ));
    }
    let plaintext = serde_json::to_vec(&json!({"format":1,"backend":config.secrets.addr,"certificate":ca.certificate,"private_key":ca.private_key}))
        .map_err(|_| Error::Transport("cannot encode TLS CA recovery package".into()))?;
    let encrypted =
        crate::backup::age_armor(&plaintext, &config.secrets.recovery.age_recipients)?.into_bytes();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    let mut file = options.open(&recovery_path).map_err(|_| {
        Error::Conflict("OpenBao CA recovery output must be a new protected file".into())
    })?;
    file.write_all(&encrypted)
        .and_then(|()| file.sync_all())
        .map_err(|_| Error::Transport("encrypted TLS CA recovery persistence failed".into()))?;
    let parent = recovery_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| Error::Transport("TLS recovery directory fsync failed".into()))?;
    Ok(format!("{:x}", Sha256::digest(&encrypted)))
}

fn ensure_ca(config: &Config) -> Result<PemMaterial> {
    let recovery_path = recovery_path(config)?;
    if let Some(mut ca) = read_material(config, CA_ACCOUNT)? {
        let exists = recovery_path.exists();
        match (&ca.recovery_sha256, exists) {
            (Some(_), false) | (None, true) => {
                return Err(Error::Conflict(
                    "OpenBao CA recovery package does not match its custody record".into(),
                ));
            }
            (Some(expected), true) => {
                let actual = persist_ca_recovery(config, &ca)?;
                if expected != &actual {
                    return Err(Error::Conflict(
                        "OpenBao CA recovery package does not match its custody record".into(),
                    ));
                }
            }
            (None, false) => ca.recovery_sha256 = Some(persist_ca_recovery(config, &ca)?),
        }
        if ca.recovery_sha256.is_some() {
            store_material(config, CA_ACCOUNT, &ca)?;
        }
        return Ok(ca);
    }
    if recovery_path.exists() {
        return Err(Error::Forbidden("encrypted OpenBao CA recovery exists but OS-keychain CA is missing; restore its custody package before provisioning".into()));
    }
    let mut ca = make_ca()?;
    store_material(config, CA_ACCOUNT, &ca)?;
    ca.recovery_sha256 = Some(persist_ca_recovery(config, &ca)?);
    store_material(config, CA_ACCOUNT, &ca)?;
    Ok(ca)
}

fn server_material(
    config: &Config,
    ca: &PemMaterial,
    account: &str,
    address: IpAddr,
    dns_names: &[String],
) -> Result<PemMaterial> {
    if let Some(server) = read_material(config, account)?
        && SshOpenBaoInfrastructure::server_certificate_matches(&server, ca, address, dns_names)?
    {
        return Ok(server);
    }
    let dir = tempfile::tempdir()
        .map_err(|_| Error::Transport("cannot create private TLS workspace".into()))?;
    let ca_key = dir.path().join("ca.key");
    let ca_cert = dir.path().join("ca.crt");
    fs::write(&ca_key, &ca.private_key)
        .map_err(|_| Error::Transport("cannot stage TLS signing key".into()))?;
    fs::write(&ca_cert, &ca.certificate)
        .map_err(|_| Error::Transport("cannot stage TLS CA".into()))?;
    let key = dir.path().join("server.key");
    let csr = dir.path().join("server.csr");
    let cert = dir.path().join("server.crt");
    let ext = dir.path().join("server.ext");
    let common_name = dns_names
        .first()
        .cloned()
        .unwrap_or_else(|| address.to_string());
    run(Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&csr)
        .arg("-subj")
        .arg(format!("/CN={common_name}")))?;
    let san = format!("IP.1={address}\n");
    let dns: String = dns_names
        .iter()
        .enumerate()
        .map(|(index, name)| format!("DNS.{}={name}\n", index + 1))
        .collect();
    fs::write(&ext, format!("[server_ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=@alt_names\n[alt_names]\n{san}{dns}"))
        .map_err(|_| Error::Transport("cannot prepare OpenBao server certificate".into()))?;
    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&csr)
        .arg("-CA")
        .arg(&ca_cert)
        .arg("-CAkey")
        .arg(&ca_key)
        .arg("-CAcreateserial")
        .args(["-days", "397", "-sha256", "-extfile"])
        .arg(&ext)
        .args(["-extensions", "server_ext", "-out"])
        .arg(&cert))?;
    let server = PemMaterial {
        certificate: fs::read_to_string(cert)
            .map_err(|_| Error::Transport("cannot read OpenBao server certificate".into()))?,
        private_key: fs::read_to_string(key)
            .map_err(|_| Error::Transport("cannot read OpenBao server private key".into()))?,
        recovery_sha256: None,
    };
    if !SshOpenBaoInfrastructure::server_certificate_matches(&server, ca, address, dns_names)? {
        return Err(Error::Transport(
            "generated OpenBao certificate failed verification".into(),
        ));
    }
    store_material(config, account, &server)?;
    Ok(server)
}

fn require_certificates(config: &Config) -> Result<String> {
    let mut bundle = Vec::new();
    if let Some(path) = &config.tls.ca_bundle {
        bundle = fs::read(path)
            .map_err(|_| Error::Forbidden("configured TLS CA bundle is unavailable".into()))?;
    }
    if config.secrets.host.is_empty() && bundle.is_empty() {
        return Err(Error::InvalidConfig(
            "external backend guest enrollment requires tls.ca_bundle".into(),
        ));
    }
    String::from_utf8(bundle)
        .map_err(|_| Error::InvalidConfig("TLS CA bundle must be UTF-8 PEM".into()))
}

fn units(config: &Config) -> Vec<GuestService> {
    if config.keycloak.host == config.secrets.host && !config.secrets.host.is_empty() {
        vec![GuestService::Keycloak]
    } else if config.observability.host == config.secrets.host && !config.secrets.host.is_empty() {
        vec![
            GuestService::Grafana,
            GuestService::Prometheus,
            GuestService::Loki,
            GuestService::Alloy,
        ]
    } else {
        Vec::new()
    }
}

impl crate::engine::SecretInfrastructure for SshOpenBaoInfrastructure {
    async fn reconcile(&self, config: &Config) -> Result<()> {
        if config.secrets.host.is_empty() {
            return Ok(());
        }
        if config.secrets.kind != crate::config::SecretsKind::Openbao
            || config.secrets.host != config.infra.host
        {
            return Err(Error::UnsupportedCapability(
                "managed OpenBao must run on the configured infra VM".into(),
            ));
        }
        let address = config.infra.address.ok_or_else(|| {
            Error::InvalidConfig("infra.address is required for managed OpenBao".into())
        })?;
        let network: ipnet::IpNet = config
            .dns
            .cidr
            .parse()
            .map_err(|_| Error::InvalidConfig("invalid management CIDR".into()))?;
        if !network.contains(&address) {
            return Err(Error::InvalidConfig(
                "infra.address must be in the management CIDR".into(),
            ));
        }
        let (endpoint, _) = Self::endpoint(config)?;
        let endpoint_host = endpoint
            .host_str()
            .ok_or_else(|| Error::InvalidConfig("OpenBao endpoint host is required".into()))?
            .trim_matches(['[', ']'])
            .to_owned();
        let ca = ensure_ca(config)?;
        crate::enrollment::render_openbao_config(
            address,
            &network.to_string(),
            &config.infra.host,
        )?;
        crate::enrollment::render_openbao_service(&network.to_string())?;
        let lock: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../../../versions.lock.yaml"))
                .map_err(|_| Error::InvalidConfig("invalid component lock".into()))?;
        let alloy = &lock["components"]["alloy"];
        let alloy_artifact_url = alloy["artifact"]
            .as_str()
            .filter(|value| {
                value.starts_with("https://github.com/grafana/alloy/releases/download/")
            })
            .ok_or_else(|| Error::UnsupportedCapability("pinned Alloy artifact URL".into()))?;
        let alloy_sha256 = alloy["sha256"]
            .as_str()
            .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .ok_or_else(|| Error::UnsupportedCapability("pinned Alloy artifact checksum".into()))?;
        let loki_host = crate::access::grafana_fqdn(config);
        let loki_ca_cert_pem = Self::tls_ca_bundle(config)?.ok_or_else(|| {
            Error::InvalidConfig("trusted Loki CA is required for audit shipping".into())
        })?;
        let loki_ca_cert_pem = String::from_utf8(loki_ca_cert_pem)
            .map_err(|_| Error::InvalidConfig("Loki CA bundle must be UTF-8 PEM".into()))?;
        let (artifact_url, sha256) = Self::agent_pin()?;
        let nodes = server_nodes(config)?;
        for &(host, address) in &nodes {
            let alias = crate::access::fqdn(config, host);
            let mut dns_names = Vec::new();
            if matches!(endpoint.host(), Some(Host::Domain(_))) {
                dns_names.push(endpoint_host.clone());
            }
            if !dns_names.contains(&alias) {
                dns_names.push(alias.clone());
            }
            let server = server_material(
                config,
                &ca,
                &server_account(config, host),
                address,
                &dns_names,
            )?;
            let peers = nodes
                .iter()
                .filter(|(peer, _)| *peer != host)
                .map(|(_, ip)| ip.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let transit_seal = config.secrets.unseal == crate::config::UnsealMode::Transit;
            let mut body = json!({
                "artifact_url":artifact_url,
                "sha256":sha256,
                "address":address.to_string(),
                "management_cidr":network.to_string(),
                "node_id":host,
                "endpoint_host":dns_names.first().unwrap_or(&alias),
                "raft_peers":peers,
                "seal":if transit_seal { "transit" } else { "shamir" },
                "ca_cert_pem":ca.certificate,
                "server_cert_pem":server.certificate,
                "server_key_pem":server.private_key,
                "loki_host":loki_host,
                "loki_ca_cert_pem":loki_ca_cert_pem,
                "alloy_artifact_url":alloy_artifact_url,
                "alloy_sha256":alloy_sha256,
                "alloy_config":include_str!("../../../assets/alloy.conf"),
                "audit_shipper_unit":include_str!("../../../assets/audit-shipper.service"),
            });
            if transit_seal {
                let transit = config.secrets.transit.as_ref().ok_or_else(|| {
                    Error::InvalidConfig("independent Transit service is required".into())
                })?;
                let transit_token = load_transit_token(&transit.token_ref)?;
                let token = std::str::from_utf8(transit_token.expose_at_transport_boundary())
                    .map_err(|_| Error::InvalidConfig("Transit token must be UTF-8".into()))?;
                body["transit_address"] = json!(transit.addr);
                body["transit_mount"] = json!(transit.mount);
                body["transit_key"] = json!(transit.key);
                body["transit_token"] = json!(token);
                if let Some(path) = &transit.ca_bundle {
                    body["transit_ca_cert_pem"] =
                        json!(fs::read_to_string(path).map_err(|_| {
                            Error::Forbidden("configured Transit CA bundle is unavailable".into())
                        })?);
                }
            }
            let request =
                SecretValue::new(serde_json::to_vec(&body).map_err(|_| {
                    Error::Transport("cannot encode OpenBao installer request".into())
                })?);
            drop(body);
            let output = crate::ssh::openbao_install_request(
                &config.management,
                address,
                &alias,
                request.expose_at_transport_boundary(),
            )
            .await?;
            let response: Value = serde_json::from_slice(&output)
                .map_err(|_| Error::Transport("invalid OpenBao installer response".into()))?;
            if response["installed"] != true {
                return Err(Error::Transport(
                    "OpenBao installer did not confirm service readiness".into(),
                ));
            }
        }
        Ok(())
    }

    async fn guest_public_config(&self, config: &Config) -> Result<GuestPublicConfig> {
        let ca_pem = if !config.secrets.host.is_empty() {
            read_material(config, CA_ACCOUNT)?.ok_or_else(|| Error::Conflict("managed OpenBao CA is not in the OS credential store; provision infra first".into()))?.certificate
        } else {
            require_certificates(config)?
        };
        Ok(GuestPublicConfig {
            backend_addr: config.secrets.addr.clone(),
            ca_pem,
            ssh_user_ca: self.ssh_user_ca.clone(),
            bootstrap_authorized_key: crate::ssh::bootstrap_public_key(&config.management).await?,
            agent_archive_url: Self::agent_pin()?.0,
            agent_archive_sha256: Self::agent_pin()?.1,
            kv_mount: config.secrets.kv_mount.clone(),
            kv_prefix: config.secrets.kv_prefix.clone(),
            reload_services: units(config),
            reload_unit: None,
            management_user: config.management.user.clone(),
        })
    }

    async fn guest_public_config_for(
        &self,
        config: &Config,
        name: &str,
    ) -> Result<GuestPublicConfig> {
        let mut public = self.guest_public_config(config).await?;
        public.reload_services = if name == config.keycloak.host {
            vec![GuestService::Keycloak]
        } else if name == config.observability.host {
            vec![
                GuestService::Grafana,
                GuestService::Prometheus,
                GuestService::Loki,
                GuestService::Alloy,
            ]
        } else {
            Vec::new()
        };
        public.reload_unit = config
            .vms
            .iter()
            .find(|vm| vm.name == name)
            .and_then(|vm| vm.reload.clone());
        Ok(public)
    }

    async fn reconcile_identity(&self, config: &Config) -> Result<()> {
        install_identity_services(config).await
    }
}

pub fn identity_install_preflight() -> Result<()> {
    let lock: serde_yaml::Value = serde_yaml::from_str(include_str!("../../../versions.lock.yaml"))
        .map_err(|_| Error::InvalidConfig("invalid component lock".into()))?;
    for name in [
        "keycloak",
        "postgresql",
        "caddy",
        "java21",
        "prometheus",
        "grafana",
        "loki",
        "alloy",
        "node-exporter",
    ] {
        let component = &lock["components"][name];
        if component["version"]
            .as_str()
            .is_none_or(|value| value.is_empty() || value.contains('x'))
            || component["sha256"].as_str().is_none_or(|value| {
                value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            || component["artifact"]
                .as_str()
                .is_none_or(|value| !value.starts_with("https://"))
        {
            return Err(Error::UnsupportedCapability(format!(
                "verified artifact pin required for {name}; identity installation stopped before guest mutation"
            )));
        }
    }
    Ok(())
}

fn idp_request(config: &Config, operation: &str) -> Result<serde_json::Map<String, Value>> {
    let idp = config
        .keycloak
        .address
        .ok_or_else(|| Error::InvalidConfig("keycloak.address required".into()))?;
    let mut access_config = config.clone();
    access_config.secrets.host.clear();
    access_config.stages.infra = crate::config::Enablement::None;
    access_config.tls.ca_bundle = Some(std::path::PathBuf::from("/etc/xenkeep/backend-ca.pem"));
    let access_config = serde_yaml::to_string(&access_config).map_err(|_| {
        Error::InvalidConfig("cannot encode server-side access configuration".into())
    })?;
    Ok(serde_json::Map::from_iter([
        ("operation".into(), Value::String(operation.into())),
        (
            "host".into(),
            Value::String(crate::access::keycloak_fqdn(config)),
        ),
        ("address".into(), Value::String(idp.to_string())),
        (
            "management_cidr".into(),
            Value::String(config.dns.cidr.clone()),
        ),
        ("login_cidrs".into(), json!([config.dns.cidr])),
        ("access_config".into(), Value::String(access_config)),
    ]))
}

pub async fn install_identity_services(config: &Config) -> Result<()> {
    identity_install_preflight()?;
    let idp = config
        .keycloak
        .address
        .ok_or_else(|| Error::InvalidConfig("keycloak.address required".into()))?;
    let obs = config
        .observability
        .address
        .ok_or_else(|| Error::InvalidConfig("observability.address required".into()))?;
    let idp_host = crate::access::fqdn(config, &config.keycloak.host);
    let obs_host = crate::access::fqdn(config, &config.observability.host);
    let idp_payload = serde_json::to_vec(&idp_request(config, "install")?)
        .map_err(|_| Error::InvalidConfig("invalid identity installer request".into()))?;
    crate::ssh::identity_install_request(&config.management, idp, &idp_host, true, &idp_payload)
        .await?;
    let obs_request = serde_json::to_vec(&json!({"host":crate::access::grafana_fqdn(config),"address":obs.to_string(),"management_cidr":config.dns.cidr,"keycloak_host":crate::access::keycloak_fqdn(config),"realm":config.keycloak.realm,"groups":{"admin":"infra-admins","operator":"infra-operators","viewer":"infra-viewers"}}))
        .map_err(|_|Error::InvalidConfig("invalid observability installer request".into()))?;
    crate::ssh::identity_install_request(&config.management, obs, &obs_host, false, &obs_request)
        .await?;
    Ok(())
}
pub async fn complete_identity_bootstrap(config: &Config) -> Result<()> {
    let address = config
        .keycloak
        .address
        .ok_or_else(|| Error::InvalidConfig("keycloak.address required".into()))?;
    let host_alias = crate::access::fqdn(config, &config.keycloak.host);
    let mut request = idp_request(config, "complete-bootstrap")?;
    for name in [
        "replacement_verified",
        "break_glass_verified",
        "recovery_custody_verified",
    ] {
        request.insert(name.into(), Value::Bool(true));
    }
    let payload = serde_json::to_vec(&request)
        .map_err(|_| Error::InvalidConfig("invalid identity installer request".into()))?;
    crate::ssh::identity_install_request(&config.management, address, &host_alias, true, &payload)
        .await
}

pub async fn identity_health(config: &Config) -> Result<()> {
    for (host, address, idp) in [
        (&config.keycloak.host, config.keycloak.address, true),
        (
            &config.observability.host,
            config.observability.address,
            false,
        ),
    ] {
        let address = address
            .ok_or_else(|| Error::InvalidConfig("service management address required".into()))?;
        crate::ssh::identity_health_request(
            &config.management,
            address,
            &crate::access::fqdn(config, host),
            idp,
        )
        .await?;
    }
    Ok(())
}
