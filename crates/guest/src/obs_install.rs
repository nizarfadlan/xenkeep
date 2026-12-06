use crate::artifact::{install_tree, pins};
use crate::common::{self, Incident, RunOpts};
use crate::idp_install::{io_error, prerequisites, switch_link};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

pub fn run() -> u8 {
    match dispatch() {
        Ok(()) => 0,
        Err(incident) => {
            eprintln!("{}", incident.message);
            incident.code
        }
    }
}

fn service(name: &str, binary: &Path, arguments: &str) -> Result<(), Incident> {
    let environment = if name == "alloy" {
        "EnvironmentFile=/etc/xenkeep/alloy.env"
    } else {
        ""
    };
    common::atomic(
        format!("/etc/systemd/system/{name}.service"),
        format!(
            "[Unit]\nDescription=Managed {name} observability service\nAfter=network-online.target\nWants=network-online.target\n[Service]\nUser={name}\nGroup={name}\n{environment}\nExecStart={} {arguments}\nRestart=on-failure\nRestartSec=5\nStateDirectory={name}\nStateDirectoryMode=0700\nWorkingDirectory=/var/lib/{name}\nUMask=0077\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectControlGroups=true\nRestrictSUIDSGID=true\nCapabilityBoundingSet=\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nReadWritePaths=/var/lib/{name}\n[Install]\nWantedBy=multi-user.target\n",
            binary.display()
        ),
        0o644,
        "root",
    )
}

fn identity_health(issuer: &str) -> Result<(), Incident> {
    common::atomic(
        "/etc/xenkeep/identity-probe.conf",
        format!("{issuer}\n"),
        0o644,
        "root",
    )?;
    common::atomic("/etc/systemd/system/xenkeep-identity-health.service", b"[Unit]\nDescription=Verified identity discovery probe\nAfter=network-online.target\n[Service]\nType=oneshot\nExecStart=/opt/xenkeep/xenkeep-guest/xenkeep-guest identity-probe\nTimeoutStartSec=15\nUMask=0077\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nReadWritePaths=/var/lib/node-exporter/textfile\n", 0o644, "root")?;
    common::atomic("/etc/systemd/system/xenkeep-identity-health.timer", b"[Unit]\nDescription=Refresh measured identity discovery health\n[Timer]\nOnBootSec=15s\nOnUnitActiveSec=60s\n[Install]\nWantedBy=timers.target\n", 0o644, "root")
}

fn architecture_member(name: &str) -> Result<String, Incident> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return Err(Incident::new(1, "unsupported guest architecture")),
    };
    Ok(format!("{name}-linux-{arch}"))
}

pub fn dispatch() -> Result<(), Incident> {
    let (value, _lock) = common::request("obs")?;
    let selected = pins(&[
        "prometheus",
        "grafana",
        "loki",
        "alloy",
        "node-exporter",
        "caddy",
    ])?;
    prerequisites(&["dpkg-deb", "curl"], "missing preinstalled prerequisite")?;
    common::tls()?;
    common::trusted("/etc/grafana/secret.env", true)?;
    for name in selected.keys() {
        common::account(name)?;
        common::directory(Path::new("/var/lib").join(name), name, 0o700)?;
    }
    let stage = tempfile::Builder::new()
        .prefix("xenkeep-obs-")
        .tempdir_in("/run")
        .map_err(io_error)?;
    let mut paths: HashMap<String, PathBuf> = HashMap::new();
    for (name, pin) in &selected {
        paths.insert(name.clone(), install_tree(name, pin, stage.path())?);
    }
    for filename in ["server.crt", "server.key", "ca.crt"] {
        let bytes = fs::read(Path::new("/etc/xenkeep/tls").join(filename)).map_err(io_error)?;
        common::atomic(
            Path::new("/etc/caddy/tls").join(filename),
            &bytes,
            0o600,
            "caddy",
        )?;
    }
    for filename in ["prometheus.yml", "loki.yaml", "alloy.conf"] {
        let bytes = fs::read(common::trusted(
            Path::new("/usr/local/libexec").join(filename),
            false,
        )?)
        .map_err(io_error)?;
        common::atomic(
            Path::new("/etc/xenkeep").join(filename),
            &bytes,
            0o644,
            "root",
        )?;
    }
    let ca = fs::read(common::trusted("/etc/xenkeep/tls/ca.crt", false)?).map_err(io_error)?;
    common::atomic("/etc/grafana/ca.crt", &ca, 0o644, "root")?;
    common::atomic("/etc/xenkeep/audit-ca.crt", &ca, 0o644, "root")?;
    let text = |name: &str| {
        value[name]
            .as_str()
            .ok_or_else(|| Incident::new(1, "invalid observability installer field"))
    };
    let host = text("host")?;
    common::atomic(
        "/etc/xenkeep/alloy.env",
        format!("XENKEEP_LOKI_URL=https://{host}/loki/api/v1/push\n"),
        0o644,
        "root",
    )?;
    let issuer = format!(
        "https://{}/realms/{}",
        text("keycloak_host")?,
        text("realm")?
    );
    let group = |name: &str| {
        value["groups"][name]
            .as_str()
            .ok_or_else(|| Incident::new(1, "invalid Grafana group mapping"))
    };
    let admin = group("admin")?;
    let operator = group("operator")?;
    let viewer = group("viewer")?;
    common::atomic(
        "/etc/grafana/grafana.ini",
        format!(
            r#"[paths]
data = /var/lib/grafana
logs = /var/lib/grafana/logs
plugins = /var/lib/grafana/plugins
[server]
http_addr = 127.0.0.1
http_port = 3000
root_url = https://{host}/
enforce_domain = true
domain = {host}
[security]
cookie_secure = true
cookie_samesite = lax
disable_gravatar = true
[users]
allow_sign_up = false
[auth]
disable_login_form = false
[auth.generic_oauth]
enabled = true
name = Infrastructure identity
client_id = grafana
scopes = openid profile email groups
auth_url = {issuer}/protocol/openid-connect/auth
token_url = {issuer}/protocol/openid-connect/token
api_url = {issuer}/protocol/openid-connect/userinfo
login_attribute_path = preferred_username
email_attribute_path = email
groups_attribute_path = groups
allowed_groups = {admin} {operator} {viewer}
role_attribute_path = contains(groups[*], '{admin}') && 'Admin' || contains(groups[*], '{operator}') && 'Editor' || contains(groups[*], '{viewer}') && 'Viewer'
role_attribute_strict = true
skip_org_role_sync = false
allow_assign_grafana_admin = false
use_pkce = true
use_refresh_token = true
tls_client_ca = /etc/grafana/ca.crt
tls_skip_verify_insecure = false
[analytics]
reporting_enabled = false
check_for_updates = false
check_for_plugin_updates = false
"#
        ),
        0o644,
        "root",
    )?;
    let grafana = paths["grafana"].display();
    common::atomic(
        "/etc/systemd/system/grafana-server.service",
        format!(
            r#"[Unit]
Description=Grafana OIDC with strict allowed groups
After=network-online.target
[Service]
User=grafana
Group=grafana
EnvironmentFile=/etc/grafana/secret.env
EnvironmentFile=-/etc/grafana/oauth.env
ExecStart={grafana}/bin/grafana server --homepath={grafana} --config=/etc/grafana/grafana.ini
Restart=on-failure
StateDirectory=grafana
StateDirectoryMode=0700
WorkingDirectory=/var/lib/grafana
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ReadWritePaths=/var/lib/grafana
[Install]
WantedBy=multi-user.target
"#
        ),
        0o644,
        "root",
    )?;
    service(
        "prometheus",
        &paths["prometheus"].join("prometheus"),
        "--config.file=/etc/xenkeep/prometheus.yml --storage.tsdb.path=/var/lib/prometheus --storage.tsdb.retention.time=15d --web.listen-address=127.0.0.1:9090",
    )?;
    service(
        "loki",
        &paths["loki"].join(architecture_member("loki")?),
        "-config.file=/etc/xenkeep/loki.yaml",
    )?;
    service(
        "alloy",
        &paths["alloy"].join(architecture_member("alloy")?),
        "run --storage.path=/var/lib/alloy --server.http.listen-addr=127.0.0.1:12345 /etc/xenkeep/alloy.conf",
    )?;
    switch_link("alloy", &paths["alloy"], "conflicting Alloy installation")?;
    common::unit("audit-shipper.service")?;
    common::run(
        ["/usr/sbin/usermod", "-a", "-G", "systemd-journal", "alloy"],
        RunOpts::default(),
    )?;
    service(
        "node-exporter",
        &paths["node-exporter"].join("node_exporter"),
        "--web.listen-address=127.0.0.1:9100 --collector.systemd --collector.systemd.unit-include=(openbao|vault|vault-agent|openbao-agent|access-reconcile|audit-shipper)[.]service --collector.textfile.directory=/var/lib/node-exporter/textfile",
    )?;
    common::directory("/var/lib/node-exporter/textfile", "root", 0o755)?;
    identity_health(&issuer)?;
    let address = common::ip_literal(text("address")?)?;
    let management = text("management_cidr")?;
    common::atomic(
        "/etc/caddy/Caddyfile",
        format!(
            r#"{{
    admin 127.0.0.1:2019
    auto_https off
}}
https://{host} {{
    bind {address}
    tls /etc/caddy/tls/server.crt /etc/caddy/tls/server.key
    @management remote_ip {management}
    handle @management {{
        handle /loki/api/v1/push {{
            reverse_proxy 127.0.0.1:3100
        }}
        reverse_proxy 127.0.0.1:3000
    }}
    respond 403
}}
"#
        ),
        0o644,
        "root",
    )?;
    switch_link("caddy", &paths["caddy"], "conflicting Caddy installation")?;
    common::unit("caddy.service")?;
    common::enable(&[
        "prometheus.service",
        "loki.service",
        "alloy.service",
        "node-exporter.service",
        "grafana-server.service",
        "caddy.service",
    ])?;
    common::enable(&["xenkeep-identity-health.timer"])?;
    for endpoint in [
        "http://127.0.0.1:9090/-/ready",
        "http://127.0.0.1:3100/ready",
        "http://127.0.0.1:12345/-/ready",
        "http://127.0.0.1:3000/api/health",
    ] {
        common::ready(endpoint, &[])?;
    }
    Ok(())
}
