use crate::{
    artifact,
    common::{self, Incident, RunOpts},
};
use ipnet::IpNet;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, ToSocketAddrs},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Duration,
};

fn invalid(message: &'static str) -> Incident {
    Incident::new(4, message)
}
fn io_error(_: std::io::Error) -> Incident {
    Incident::new(
        1,
        "OpenBao installation failed; inspect protected service state",
    )
}
fn command(argv: &[&str]) -> Result<(), Incident> {
    common::run(
        argv,
        RunOpts {
            timeout: Duration::from_secs(180),
            ..Default::default()
        },
    )
    .map_err(|_| Incident::new(1, "OpenBao installation command failed"))
}
fn field<'a>(r: &'a Value, key: &str) -> Result<&'a str, Incident> {
    r.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("invalid installer field"))
}
fn hostname(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && p.as_bytes()[0].is_ascii_lowercase_or_digit()
                && p.as_bytes()[p.len() - 1].is_ascii_lowercase_or_digit()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase_or_digit() || b == b'-')
        })
}
trait LowerDigit {
    fn is_ascii_lowercase_or_digit(&self) -> bool;
}
impl LowerDigit for u8 {
    fn is_ascii_lowercase_or_digit(&self) -> bool {
        self.is_ascii_lowercase() || self.is_ascii_digit()
    }
}
fn identifier(s: &str, max: usize, trailing: bool) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.as_bytes()[0].is_ascii_lowercase_or_digit()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase_or_digit() || b == b'_' || b == b'-')
        && (!trailing || s.as_bytes()[s.len() - 1].is_ascii_lowercase_or_digit())
}
fn usable(ip: IpAddr, net: IpNet) -> bool {
    net.contains(&ip)
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && match (ip, net) {
            (IpAddr::V4(ip), IpNet::V4(n)) if n.prefix_len() < 31 => {
                ip != n.network() && ip != n.broadcast()
            }
            _ => true,
        }
}
fn transit_url(s: &str) -> Result<reqwest::Url, Incident> {
    let u = reqwest::Url::parse(s).map_err(|_| invalid("invalid Transit address"))?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.port() == Some(0)
        || u.query().is_some()
        || u.fragment().is_some()
        || !matches!(u.path(), "" | "/")
    {
        return Err(invalid("invalid Transit address"));
    }
    Ok(u)
}
fn validate(r: &Value) -> Result<(IpAddr, IpNet), Incident> {
    let object = r
        .as_object()
        .ok_or_else(|| invalid("invalid installer request"))?;
    let mut keys: BTreeSet<&str> = [
        "artifact_url",
        "sha256",
        "address",
        "management_cidr",
        "node_id",
        "endpoint_host",
        "ca_cert_pem",
        "server_cert_pem",
        "server_key_pem",
        "loki_host",
        "loki_ca_cert_pem",
        "alloy_artifact_url",
        "alloy_sha256",
        "alloy_config",
        "audit_shipper_unit",
        "raft_peers",
        "seal",
    ]
    .into_iter()
    .collect();
    let transit = field(r, "seal")? == "transit";
    if transit {
        keys.extend([
            "transit_address",
            "transit_mount",
            "transit_key",
            "transit_token",
        ]);
    } else if field(r, "seal")? != "shamir" {
        return Err(invalid("invalid installer request"));
    }
    if keys.iter().any(|k| !object.contains_key(*k))
        || object
            .keys()
            .any(|k| !keys.contains(k.as_str()) && !(transit && k == "transit_ca_cert_pem"))
    {
        return Err(invalid("invalid installer request"));
    }
    for (k, v) in object {
        let s = v
            .as_str()
            .ok_or_else(|| invalid("invalid installer field"))?;
        if s.contains('\0') || (s.is_empty() && k != "raft_peers") {
            return Err(invalid("invalid installer field"));
        }
    }
    for key in ["sha256", "alloy_sha256"] {
        let s = field(r, key)?;
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("invalid archive checksum"));
        }
    }
    for key in ["endpoint_host", "loki_host"] {
        let s = field(r, key)?;
        if s.parse::<IpAddr>().is_err() && !hostname(s) {
            return Err(invalid("invalid endpoint host"));
        }
        if key == "loki_host" && !hostname(s) {
            return Err(invalid("invalid Loki host"));
        }
    }
    if !identifier(field(r, "node_id")?, 63, true) {
        return Err(invalid("invalid Raft node id"));
    }
    let address: IpAddr = field(r, "address")?
        .parse()
        .map_err(|_| invalid("invalid management address or CIDR"))?;
    let net: IpNet = field(r, "management_cidr")?
        .parse()
        .map_err(|_| invalid("invalid management address or CIDR"))?;
    if net.prefix_len() == 0 || net.addr() != net.network() || !usable(address, net) {
        return Err(invalid(
            "OpenBao address is outside the usable management network",
        ));
    }
    if field(r, "endpoint_host")?
        .parse::<IpAddr>()
        .is_ok_and(|host| host != address)
    {
        return Err(invalid("endpoint IP does not match listener"));
    }
    let mut seen = BTreeSet::new();
    if !field(r, "raft_peers")?.is_empty() {
        for p in field(r, "raft_peers")?.split(',') {
            let ip = p
                .parse::<IpAddr>()
                .map_err(|_| invalid("invalid Raft peer"))?;
            if !usable(ip, net) || ip == address || !seen.insert(ip) {
                return Err(invalid(
                    "Raft peer is outside the usable management network or duplicated",
                ));
            }
        }
    }
    for key in ["ca_cert_pem", "server_cert_pem", "loki_ca_cert_pem"] {
        let s = field(r, key)?;
        if !s.contains("-----BEGIN CERTIFICATE-----")
            || (key != "server_cert_pem" && s.contains("PRIVATE KEY"))
        {
            return Err(invalid("TLS certificate material is incomplete"));
        }
    }
    if !field(r, "server_key_pem")?.contains("-----BEGIN") {
        return Err(invalid("TLS certificate material is incomplete"));
    }
    if transit {
        transit_url(field(r, "transit_address")?)?;
        for k in ["transit_mount", "transit_key"] {
            if !identifier(field(r, k)?, 64, false) {
                return Err(invalid("invalid Transit mount or key"));
            }
        }
    }
    for key in ["loki_ca_cert_pem", "transit_ca_cert_pem"] {
        if r.get(key).and_then(Value::as_str).is_some_and(|s| {
            s.contains("PRIVATE KEY")
                || reqwest::Certificate::from_pem_bundle(s.as_bytes())
                    .map_or(true, |c| c.is_empty())
        }) {
            return Err(invalid("invalid CA trust bundle"));
        }
    }
    Ok((address, net))
}
fn quoted(s: &str) -> String {
    Value::String(s.into()).to_string()
}
fn host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(_) => format!("[{ip}]"),
        _ => ip.to_string(),
    }
}
fn config_files(
    r: &Value,
    ip: IpAddr,
    net: IpNet,
    transit_ips: &[IpAddr],
) -> Result<(String, String, String), Incident> {
    let h = host(ip);
    let mut joins = String::new();
    if !field(r, "raft_peers")?.is_empty() {
        for peer in field(r, "raft_peers")?.split(',') {
            let p = peer.parse().map_err(|_| invalid("invalid Raft peer"))?;
            joins.push_str(&format!("  retry_join {{\n    leader_api_addr = {}\n    leader_ca_cert_file = \"/etc/openbao/tls/ca.crt\"\n  }}\n",quoted(&format!("https://{}:8200",host(p)))));
        }
    }
    let mut hcl = format!(
        "ui = true\ndisable_mlock = true\napi_addr = {}\ncluster_addr = {}\n\nstorage \"raft\" {{\n  path = \"/var/lib/openbao/raft\"\n  node_id = {}\n{joins}}}\n\nlistener \"tcp\" {{\n  address = {}\n  cluster_address = {}\n  tls_disable = false\n  tls_min_version = \"tls12\"\n  tls_cert_file = \"/etc/openbao/tls/server.crt\"\n  tls_key_file = \"/etc/openbao/tls/server.key\"\n}}\n\ntelemetry {{\n  disable_hostname = true\n}}\n",
        quoted(&format!("https://{h}:8200")),
        quoted(&format!("https://{h}:8201")),
        quoted(field(r, "node_id")?),
        quoted(&format!("{h}:8200")),
        quoted(&format!("{h}:8201"))
    );
    if field(r, "seal")? == "transit" {
        hcl.push_str(&format!("\nseal \"transit\" {{\n  address = {}\n  key_name = {}\n  mount_path = {}\n  disable_renewal = \"false\"\n",quoted(field(r,"transit_address")?),quoted(field(r,"transit_key")?),quoted(&format!("{}/",field(r,"transit_mount")?))));
        if r.get("transit_ca_cert_pem").is_some() {
            hcl.push_str("  tls_ca_cert = \"/etc/openbao/tls/transit-ca.crt\"\n");
        }
        hcl.push_str("}\n");
    }
    let family = if ip.is_ipv4() { "ip" } else { "ip6" };
    let firewall = format!(
        "table inet xenkeep-openbao {{\n  chain input {{\n    type filter hook input priority -5; policy accept;\n    {family} saddr {net} tcp dport {{ 8200, 8201 }} accept\n    tcp dport {{ 8200, 8201 }} drop\n  }}\n}}\n"
    );
    let mut service = include_str!("../../../assets/openbao.service").to_owned();
    // The shipped baseline has the same sandbox; listener access is installation-specific.
    service = service
        .lines()
        .filter(|l| !l.starts_with("IPAddressAllow="))
        .collect::<Vec<_>>()
        .join("\n");
    let mut allows = format!("IPAddressAllow=localhost\nIPAddressAllow={net}\n");
    for ip in transit_ips {
        allows.push_str(&format!("IPAddressAllow={ip}\n"));
    }
    service = service.replace("[Install]", &(allows + "[Install]"));
    service.push('\n');
    Ok((hcl, firewall, service))
}

fn prepare_audit_spool(path: &Path, owner: u32, group: u32) -> Result<(), Incident> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("unsafe audit spool directory"))?;
    if fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(invalid("unsafe audit spool directory"));
    }
    fs::create_dir_all(parent).map_err(io_error)?;
    std::os::unix::fs::chown(parent, Some(owner), Some(group)).map_err(io_error)?;
    fs::set_permissions(parent, fs::Permissions::from_mode(0o750)).map_err(io_error)?;
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::APPEND
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::from_bits_truncate(0o660),
    )
    .map_err(|_| invalid("unsafe audit spool"))?;
    let file = File::from(file);
    let m = file.metadata().map_err(io_error)?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(invalid("unsafe audit spool"));
    }
    rustix::fs::fchown(
        &file,
        Some(rustix::process::Uid::from_raw(owner)),
        Some(rustix::process::Gid::from_raw(group)),
    )
    .map_err(|_| invalid("unsafe audit spool"))?;
    file.set_permissions(fs::Permissions::from_mode(0o660))
        .map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(io_error)
}
fn write(path: &str, data: &[u8], mode: u32, group: Option<u32>) -> Result<bool, Incident> {
    let p = Path::new(path);
    let changed = match fs::symlink_metadata(p) {
        Ok(m) => {
            if !m.is_file() {
                return Err(invalid("installer target is not a regular file"));
            }
            fs::read(p).map_err(io_error)? != data
                || m.mode() & 0o777 != mode
                || m.uid() != 0
                || m.gid() != group.unwrap_or(0)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => return Err(io_error(e)),
    };
    if changed {
        common::atomic(p, data, mode, "root")?;
        if let Some(g) = group {
            std::os::unix::fs::chown(p, Some(0), Some(g)).map_err(io_error)?;
        }
    }
    Ok(changed)
}
fn check_tls(r: &Value, ip: IpAddr) -> Result<(), Incident> {
    let dir = tempfile::tempdir().map_err(io_error)?;
    for (name, key) in [
        ("ca.crt", "ca_cert_pem"),
        ("server.crt", "server_cert_pem"),
        ("server.key", "server_key_pem"),
    ] {
        let p = dir.path().join(name);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(p)
            .map_err(io_error)?;
        f.write_all(field(r, key)?.as_bytes()).map_err(io_error)?;
    }
    let ca = dir.path().join("ca.crt");
    let cert = dir.path().join("server.crt");
    let key = dir.path().join("server.key");
    let ca = ca.to_str().ok_or_else(|| invalid("invalid TLS path"))?;
    let cert = cert.to_str().ok_or_else(|| invalid("invalid TLS path"))?;
    let key = key.to_str().ok_or_else(|| invalid("invalid TLS path"))?;
    command(&[
        "/usr/bin/openssl",
        "verify",
        "-CAfile",
        ca,
        "-verify_ip",
        &ip.to_string(),
        cert,
    ])?;
    if field(r, "endpoint_host")?.parse::<IpAddr>().is_err() {
        command(&[
            "/usr/bin/openssl",
            "verify",
            "-CAfile",
            ca,
            "-verify_hostname",
            field(r, "endpoint_host")?,
            cert,
        ])?;
    }
    let a = common::run_output(
        ["/usr/bin/openssl", "x509", "-noout", "-pubkey", "-in", cert],
        RunOpts::default(),
    )?;
    let b = common::run_output(
        ["/usr/bin/openssl", "pkey", "-pubout", "-in", key],
        RunOpts::default(),
    )?;
    if a.stdout.is_empty() || a.stdout != b.stdout {
        return Err(invalid(
            "OpenBao server certificate and private key do not match",
        ));
    }
    Ok(())
}
fn archive_binary(url: &str, sha: &str, project: &str, member: &str) -> Result<Vec<u8>, Incident> {
    let u =
        reqwest::Url::parse(url).map_err(|_| invalid("OpenBao artifact URL is not approved"))?;
    if u.scheme() != "https"
        || u.host_str() != Some("github.com")
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || !u
            .path()
            .starts_with(&format!("/{project}/releases/download/"))
    {
        return Err(invalid("OpenBao artifact URL is not approved"));
    }
    let dir = tempfile::tempdir().map_err(io_error)?;
    let package = dir
        .path()
        .join(if member == "bao" { "a.tar.gz" } else { "a.zip" });
    artifact::fetch(
        &artifact::Pin {
            version: String::new(),
            url: url.into(),
            sha256: sha.into(),
        },
        &package,
    )?;
    let stage = dir.path().join("stage");
    extract_archive(&package, &stage, member)
}
fn extract_archive(package: &Path, stage: &Path, member: &str) -> Result<Vec<u8>, Incident> {
    if member == "bao" {
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(
            File::open(package).map_err(io_error)?,
        ));
        let mut selected = false;
        for (index, entry) in archive
            .entries()
            .map_err(|_| invalid("OpenBao archive is invalid"))?
            .enumerate()
        {
            if index > 256 {
                return Err(invalid("OpenBao archive contains too many entries"));
            }
            let entry = entry.map_err(|_| invalid("OpenBao archive is invalid"))?;
            let path = entry
                .path()
                .map_err(|_| invalid("OpenBao archive is invalid"))?;
            if path == Path::new("bao") || path == Path::new("./bao") {
                if selected
                    || !entry.header().entry_type().is_file()
                    || entry.size() == 0
                    || entry.size() > 256 * 1024 * 1024
                {
                    return Err(invalid("OpenBao archive has an invalid executable member"));
                }
                selected = true;
            }
        }
        if !selected {
            return Err(invalid("OpenBao archive has no bao executable"));
        }
    } else {
        let mut archive = zip::ZipArchive::new(File::open(package).map_err(io_error)?)
            .map_err(|_| invalid("invalid Alloy archive"))?;
        if archive.len() > 256 {
            return Err(invalid("invalid Alloy archive"));
        }
        let mut selected = false;
        for index in 0..archive.len() {
            let entry = archive
                .by_index(index)
                .map_err(|_| invalid("invalid Alloy archive"))?;
            if entry.name().map_err(|_| invalid("invalid Alloy archive"))? == member {
                if selected || entry.size() == 0 || entry.size() > 512 * 1024 * 1024 {
                    return Err(invalid("invalid Alloy archive"));
                }
                selected = true;
            }
        }
        if !selected {
            return Err(invalid("invalid Alloy archive"));
        }
    }
    artifact::unpack(package, stage)?;
    let path = stage.join(member);
    let metadata = fs::symlink_metadata(&path).map_err(io_error)?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len()
            > if member == "bao" {
                256 * 1024 * 1024
            } else {
                512 * 1024 * 1024
            }
    {
        return Err(invalid("invalid executable archive member"));
    }
    fs::read(path).map_err(io_error)
}
fn transit_addresses(url: &reqwest::Url) -> Result<BTreeSet<IpAddr>, Incident> {
    let host = url
        .host_str()
        .ok_or_else(|| invalid("cannot resolve Transit service address"))?;
    let literal = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return Ok(BTreeSet::from([ip]));
    }
    let mut addresses = BTreeSet::new();
    for address in (literal, url.port_or_known_default().unwrap_or(443))
        .to_socket_addrs()
        .map_err(|_| invalid("cannot resolve Transit service address"))?
    {
        addresses.insert(address.ip());
    }
    if addresses.is_empty() {
        return Err(invalid("Transit service resolved no addresses"));
    }
    Ok(addresses)
}
/// Apply the fixed OpenBao firewall as one nftables transaction.
pub fn firewall() -> Result<(), Incident> {
    if !rustix::process::geteuid().is_root() {
        return Err(invalid(
            "OpenBao installer requires its restricted root entry point",
        ));
    }
    common::trusted(Path::new("/etc/openbao/nftables.conf"), true)?;
    let rules = fs::read("/etc/openbao/nftables.conf").map_err(io_error)?;
    let exists = command(&["/usr/sbin/nft", "list", "table", "inet", "xenkeep-openbao"]).is_ok();
    let mut rules_file = tempfile::Builder::new()
        .prefix("xenkeep-nft-")
        .tempfile_in("/run")
        .map_err(io_error)?;
    rules_file
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(io_error)?;
    if exists {
        rules_file
            .write_all(b"delete table inet xenkeep-openbao\n")
            .map_err(io_error)?;
    }
    rules_file.write_all(&rules).map_err(io_error)?;
    rules_file.as_file().sync_all().map_err(io_error)?;
    let path = rules_file
        .path()
        .to_str()
        .ok_or_else(|| invalid("invalid firewall rules path"))?;
    command(&["/usr/sbin/nft", "-f", path])
}
fn shipper(r: &Value) -> Result<(), Incident> {
    let member = match std::env::consts::ARCH {
        "x86_64" => "alloy-linux-amd64",
        "aarch64" => "alloy-linux-arm64",
        _ => return Err(Incident::new(1, "unsupported guest architecture")),
    };
    let binary = archive_binary(
        field(r, "alloy_artifact_url")?,
        field(r, "alloy_sha256")?,
        "grafana/alloy",
        member,
    )?;
    let assets = Path::new("/usr/local/libexec/xenkeep-assets");
    if fs::symlink_metadata(assets).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(invalid("untrusted audit shipper asset directory"));
    }
    fs::create_dir_all(assets).map_err(io_error)?;
    write(
        "/usr/local/libexec/xenkeep-assets/alloy.conf",
        field(r, "alloy_config")?.as_bytes(),
        0o644,
        None,
    )?;
    write(
        "/usr/local/libexec/xenkeep-assets/audit-shipper.service",
        field(r, "audit_shipper_unit")?.as_bytes(),
        0o644,
        None,
    )?;
    write(
        &format!("/opt/xenkeep/alloy/{member}"),
        &binary,
        0o755,
        None,
    )?;
    write(
        "/etc/xenkeep/audit-ca.crt",
        field(r, "loki_ca_cert_pem")?.as_bytes(),
        0o644,
        None,
    )?;
    write(
        "/etc/xenkeep/audit-alloy.conf",
        field(r, "alloy_config")?.as_bytes(),
        0o644,
        None,
    )?;
    write(
        "/etc/xenkeep/audit-shipper.env",
        format!(
            "XENKEEP_LOKI_URL=https://{}/loki/api/v1/push\n",
            field(r, "loki_host")?
        )
        .as_bytes(),
        0o600,
        None,
    )?;
    let unit = field(r, "audit_shipper_unit")?.replace("alloy-linux-amd64", member);
    write(
        "/etc/systemd/system/audit-shipper.service",
        unit.as_bytes(),
        0o644,
        None,
    )?;
    command(&["/usr/bin/systemctl", "daemon-reload"])?;
    command(&[
        "/usr/bin/systemctl",
        "enable",
        "--now",
        "audit-shipper.service",
    ])
}
fn install(r: &Value, ip: IpAddr, net: IpNet) -> Result<(), Incident> {
    let binary = archive_binary(
        field(r, "artifact_url")?,
        field(r, "sha256")?,
        "openbao/openbao",
        "bao",
    )?;
    check_tls(r, ip)?;
    match fs::symlink_metadata("/etc/openbao/tls/ca.crt") {
        Ok(m) => {
            if !m.is_file()
                || fs::read("/etc/openbao/tls/ca.crt").map_err(io_error)?
                    != field(r, "ca_cert_pem")?.as_bytes()
            {
                return Err(Incident::new(
                    3,
                    "installed OpenBao CA changed; explicit trust rotation is required",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(e)),
    }
    common::account("openbao")?;
    let uid = common::uid("openbao")?;
    let gid = common::gid("openbao")?;
    for (path, owner, mode) in [
        ("/etc/openbao", 0, 0o750),
        ("/etc/openbao/tls", 0, 0o750),
        ("/var/lib/openbao", uid, 0o700),
        ("/var/lib/openbao/raft", uid, 0o700),
    ] {
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(invalid("unsafe OpenBao directory"));
        }
        fs::create_dir_all(path).map_err(io_error)?;
        std::os::unix::fs::chown(path, Some(owner), Some(gid)).map_err(io_error)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(io_error)?;
    }
    prepare_audit_spool(Path::new("/var/log/openbao/audit.json"), 0, gid)?;
    let transit_ips = if field(r, "seal")? == "transit" {
        transit_addresses(&transit_url(field(r, "transit_address")?)?)?
    } else {
        BTreeSet::new()
    };
    let (hcl, rules, service) =
        config_files(r, ip, net, &transit_ips.into_iter().collect::<Vec<_>>())?;
    let mut changed = false;
    for (path, key, mode, group) in [
        ("/etc/openbao/tls/ca.crt", "ca_cert_pem", 0o644, None),
        (
            "/etc/openbao/tls/server.crt",
            "server_cert_pem",
            0o644,
            None,
        ),
        (
            "/etc/openbao/tls/server.key",
            "server_key_pem",
            0o640,
            Some(gid),
        ),
    ] {
        changed |= write(path, field(r, key)?.as_bytes(), mode, group)?;
    }
    changed |= write("/etc/openbao/openbao.hcl", hcl.as_bytes(), 0o640, Some(gid))?;
    let firewall_changed = write("/etc/openbao/nftables.conf", rules.as_bytes(), 0o600, None)?;
    let unit = "[Unit]\nDescription=Management-only OpenBao ingress firewall\nBefore=openbao.service\nAfter=local-fs.target\n[Service]\nType=oneshot\nExecStart=/opt/xenkeep/xenkeep-guest/xenkeep-guest openbao-install firewall\nRemainAfterExit=true\nUMask=0077\n[Install]\nWantedBy=multi-user.target\n";
    let unit_changed = write(
        "/etc/systemd/system/xenkeep-openbao-firewall.service",
        unit.as_bytes(),
        0o644,
        None,
    )?;
    changed |= write(
        "/etc/systemd/system/openbao.service",
        service.as_bytes(),
        0o644,
        None,
    )?;
    if field(r, "seal")? == "transit" {
        if let Some(ca) = r.get("transit_ca_cert_pem").and_then(Value::as_str) {
            changed |= write(
                "/etc/openbao/tls/transit-ca.crt",
                ca.as_bytes(),
                0o644,
                None,
            )?;
        }
        common::directory(Path::new("/etc/openbao/credentials"), "root", 0o700)?;
        changed |= write(
            "/etc/openbao/credentials/transit-token",
            field(r, "transit_token")?.as_bytes(),
            0o600,
            None,
        )?;
        let override_unit = "[Service]\nLoadCredential=transit-token:/etc/openbao/credentials/transit-token\nExecStart=\nExecStart=/bin/sh -ec 'BAO_TOKEN=\"$$(cat \"$$CREDENTIALS_DIRECTORY/transit-token\")\"; test -n \"$$BAO_TOKEN\"; VAULT_TOKEN=\"$$BAO_TOKEN\"; export BAO_TOKEN VAULT_TOKEN; exec /usr/local/bin/bao server -config=/etc/openbao/openbao.hcl'\n";
        changed |= write(
            "/etc/systemd/system/openbao.service.d/transit.conf",
            override_unit.as_bytes(),
            0o644,
            None,
        )?;
    }
    changed |= write("/usr/local/bin/bao", &binary, 0o755, None)?;
    if !Path::new("/usr/sbin/nft").is_file() {
        return Err(Incident::new(
            1,
            "nftables is not installed; ingress firewall is mandatory",
        ));
    }
    command(&["/usr/bin/systemctl", "daemon-reload"])?;
    for (unit, dirty) in [
        (
            "xenkeep-openbao-firewall.service",
            firewall_changed || unit_changed,
        ),
        ("openbao.service", changed),
    ] {
        let active = command(&["/usr/bin/systemctl", "is-active", "--quiet", unit]).is_ok();
        command(&["/usr/bin/systemctl", "enable", unit])?;
        if dirty || !active {
            command(&[
                "/usr/bin/systemctl",
                if active { "restart" } else { "start" },
                unit,
            ])?;
        }
    }
    command(&[
        "/usr/bin/systemctl",
        "is-active",
        "--quiet",
        "openbao.service",
    ])
    .map_err(|_| Incident::new(1, "OpenBao service did not become active"))?;
    // Shipper failure must never stop or truncate local audit.
    shipper(r)
}
/// Install a TLS/Raft OpenBao server from the restricted JSON request.
pub fn dispatch() -> Result<(), Incident> {
    if !rustix::process::geteuid().is_root() || std::env::args_os().count() != 2 {
        return Err(invalid(
            "OpenBao installer requires its restricted root entry point",
        ));
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let mut raw = Vec::new();
    std::io::stdin()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(io_error)?;
    if raw.len() > 1024 * 1024 {
        return Err(invalid("installer request exceeded size limit"));
    }
    let r = common::parse_json_unique(&raw)?;
    let (ip, net) = validate(&r)?;
    install(&r, ip, net)?;
    println!("{{\"installed\":true}}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        serde_json::json!({"artifact_url":"https://github.com/openbao/openbao/releases/download/v2.0.0/a.tar.gz","sha256":"0".repeat(64),"address":"192.0.2.10","management_cidr":"192.0.2.0/24","node_id":"infra01","endpoint_host":"bao.example.invalid","ca_cert_pem":"-----BEGIN CERTIFICATE-----\nca","server_cert_pem":"-----BEGIN CERTIFICATE-----\nserver","server_key_pem":"-----BEGIN PRIVATE KEY-----\nkey","loki_host":"obs.example.invalid","loki_ca_cert_pem":"-----BEGIN CERTIFICATE-----\nloki","alloy_artifact_url":"https://github.com/grafana/alloy/releases/download/v1.0.0/a.zip","alloy_sha256":"1".repeat(64),"alloy_config":"reviewed","audit_shipper_unit":"reviewed","raft_peers":"192.0.2.13,192.0.2.14","seal":"transit","transit_address":"https://transit.example.invalid:8200","transit_mount":"transit","transit_key":"autounseal","transit_token":"test-only"})
    }
    #[test]
    fn spool_survives_reinstall_and_shipment_failure_and_refuses_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let spool = d.path().join("audit/audit.json");
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        prepare_audit_spool(&spool, uid, gid).unwrap();
        fs::write(&spool, b"previous durable audit event\n").unwrap();
        prepare_audit_spool(&spool, uid, gid).unwrap();
        assert_eq!(fs::read(&spool).unwrap(), b"previous durable audit event\n");
        assert_eq!(fs::metadata(&spool).unwrap().mode() & 0o777, 0o660);
        assert_eq!(
            fs::metadata(spool.parent().unwrap()).unwrap().mode() & 0o777,
            0o750
        );
        let outside = d.path().join("foreign");
        fs::write(&outside, b"do not change").unwrap();
        fs::remove_file(&spool).unwrap();
        std::os::unix::fs::symlink(&outside, &spool).unwrap();
        assert!(prepare_audit_spool(&spool, uid, gid).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"do not change");
        fs::remove_file(&spool).unwrap();
        fs::write(&spool, b"local audit survives offline Loki\n").unwrap();
        let mut request = fixture();
        request["alloy_artifact_url"] = Value::String("https://example.com/denied".into());
        assert!(shipper(&request).is_err());
        assert_eq!(
            fs::read(&spool).unwrap(),
            b"local audit survives offline Loki\n"
        );
    }
    #[test]
    fn openbao_installer_builds_transit_raft_configuration_and_rejects_foreign_peers() {
        let mut r = fixture();
        let ip = "192.0.2.10".parse().unwrap();
        let net = "192.0.2.0/24".parse().unwrap();
        let (hcl, _, service) =
            config_files(&r, ip, net, &["203.0.113.9".parse().unwrap()]).unwrap();
        assert_eq!(hcl.matches("retry_join {").count(), 2);
        assert!(hcl.contains("leader_api_addr = \"https://192.0.2.13:8200\""));
        assert!(hcl.contains("leader_api_addr = \"https://192.0.2.14:8200\""));
        assert!(hcl.contains("seal \"transit\" {"));
        assert!(hcl.contains("mount_path = \"transit/\""));
        assert!(!hcl.contains("test-only"));
        assert!(service.contains("IPAddressAllow=203.0.113.9"));
        r["raft_peers"] = Value::String("198.51.100.7".into());
        assert!(validate(&r).is_err());
        r["seal"] = Value::String("shamir".into());
        r["raft_peers"] = Value::String(String::new());
        r.as_object_mut()
            .unwrap()
            .retain(|k, _| !k.starts_with("transit_"));
        let (hcl, _, service) = config_files(&r, ip, net, &[]).unwrap();
        assert!(!hcl.contains("retry_join {"));
        assert!(!hcl.contains("seal \"transit\""));
        assert!(!service.contains("203.0.113.9"));
    }
    #[test]
    fn extracts_a_valid_openbao_archive() {
        let directory = tempfile::tempdir().unwrap();
        let archive_path = directory.path().join("bao.tar.gz");
        let encoder = flate2::write::GzEncoder::new(
            File::create(&archive_path).unwrap(),
            flate2::Compression::default(),
        );
        let mut archive = tar::Builder::new(encoder);
        let bytes = b"bao executable";
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        archive.append_data(&mut header, "bao", &bytes[..]).unwrap();
        archive.into_inner().unwrap().finish().unwrap();
        let stage = directory.path().join("stage");
        assert_eq!(
            extract_archive(&archive_path, &stage, "bao").unwrap(),
            bytes
        );
    }

    #[test]
    fn resolves_ipv6_transit_literals_without_dns() {
        let url = transit_url("https://[2001:db8::20]:8200").unwrap();
        assert_eq!(
            transit_addresses(&url).unwrap(),
            BTreeSet::from(["2001:db8::20".parse::<IpAddr>().unwrap()])
        );
    }
}
