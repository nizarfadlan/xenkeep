//! Reviewed guest configuration. Only the response wrapper crosses the cloud-init boundary.
use std::net::IpAddr;

use serde::Serialize;

use crate::{EnrollmentRequest, Error, MachineEnrollment, Result, SecretValue};

const GUEST_SCRIPT: &str = include_str!("../../../assets/guest-enroll.sh");
const AGENT_CONFIG: &str = include_str!("../../../assets/agent.hcl");
const SERVER_CONFIG: &str = include_str!("../../../assets/openbao.hcl");
const SERVER_SERVICE: &str = include_str!("../../../assets/openbao.service");

#[derive(Debug, Clone, Copy)]
pub enum GuestService {
    Keycloak,
    Grafana,
    Prometheus,
    Loki,
    Alloy,
}

impl GuestService {
    fn unit(self) -> &'static str {
        match self {
            Self::Keycloak => "keycloak.service",
            Self::Grafana => "grafana-server.service",
            Self::Prometheus => "prometheus.service",
            Self::Loki => "loki.service",
            Self::Alloy => "alloy.service",
        }
    }
}

/// Public, approved installation facts, never private CA/SSH keys or machine credentials.
#[derive(Debug)]
pub struct GuestPublicConfig {
    pub backend_addr: String,
    pub ca_pem: String,
    pub ssh_user_ca: String,
    pub bootstrap_authorized_key: String,
    pub agent_archive_url: String,
    pub agent_archive_sha256: String,
    pub kv_mount: String,
    pub kv_prefix: String,
    pub reload_services: Vec<GuestService>,
    pub reload_unit: Option<String>,
    pub management_user: String,
}

#[derive(Serialize)]
struct GuestConfig<'a> {
    backend_addr: &'a str,
    agent_archive_url: &'a str,
    agent_archive_sha256: &'a str,
    wrapping_creation_path: &'a str,
    ledger_path: String,
    reload_services: Vec<&'static str>,
    reload_unit: Option<&'a str>,
}

#[derive(Serialize)]
struct WriteFile {
    path: String,
    owner: &'static str,
    permissions: &'static str,
    content: String,
}

impl WriteFile {
    fn new(path: &str, permissions: &'static str, content: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            owner: "root:root",
            permissions,
            content: content.into(),
        }
    }
}

#[derive(Serialize)]
struct CloudInit<'a> {
    hostname: &'a str,
    fqdn: &'a str,
    manage_etc_hosts: bool,
    ssh_deletekeys: bool,
    ssh_genkeytypes: [&'static str; 2],
    ssh_authorized_keys: [&'a str; 1],
    users: Vec<serde_json::Value>,
    write_files: Vec<WriteFile>,
    runcmd: Vec<Vec<&'static str>>,
}

fn invalid(message: &str) -> Error {
    Error::InvalidConfig(message.into())
}

fn json<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|_| invalid("cannot encode public guest configuration"))
}

fn hcl(value: &str) -> Result<String> {
    // JSON string escaping also fits HCL; additionally disable HCL template interpolation.
    Ok(json(value)?.replace("${", "$${").replace("%{", "%%{"))
}

fn segment(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn path(value: &str) -> bool {
    value.split('/').all(segment)
}

fn hostname(value: &str) -> bool {
    value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

fn https(value: &str, allow_path: bool) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (allow_path || matches!(url.path(), "" | "/"))
    })
}

fn public_ssh(value: &str) -> bool {
    let mut fields = value.split_whitespace();
    matches!(
        fields.next(),
        Some("ssh-ed25519" | "ssh-rsa" | "ecdsa-sha2-nistp256")
    ) && fields.next().is_some_and(|data| {
        data.len() >= 16
            && data
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
    }) && !value.contains(['\r', '\n', '\0'])
}

fn validate(
    request: &EnrollmentRequest,
    enrollment: &MachineEnrollment,
    public: &GuestPublicConfig,
) -> Result<()> {
    let marker = &request.request_marker;
    if marker.len() != 64
        || !marker.bytes().all(|c| c.is_ascii_hexdigit())
        || enrollment.request_marker != *marker
        || *marker != crate::model::enrollment_marker(&request.deployment, &request.vm_name)
        || enrollment.wrapping_creation_path
            != format!(
                "auth/approle/role/{}/secret-id",
                crate::model::machine_role(&request.vm_name)
            )
    {
        return Err(invalid(
            "machine enrollment does not match its request or exact wrapping creation path",
        ));
    }
    if enrollment.expires_in.is_zero()
        || enrollment.expires_in > std::time::Duration::from_secs(600)
    {
        return Err(invalid(
            "wrapping token is expired or exceeds the ten-minute enrollment window",
        ));
    }
    let wrapper = enrollment.wrapping_token.expose_at_transport_boundary();
    if wrapper.is_empty()
        || wrapper.len() > 4096
        || !wrapper.iter().all(|c| c.is_ascii_graphic())
        || enrollment.role_id.is_empty()
        || enrollment.role_id.contains(['\r', '\n', '\0'])
    {
        return Err(invalid(
            "machine enrollment credential is empty or malformed",
        ));
    }
    if !hostname(&request.vm_name)
        || request.vm_name.contains('.')
        || !hostname(&request.fqdn)
        || !request.fqdn.starts_with(&format!("{}.", request.vm_name))
        || request
            .alt_names
            .iter()
            .any(|alt_name| !hostname(alt_name) || alt_name == &request.fqdn)
        || !https(&public.backend_addr, false)
        || !https(&public.agent_archive_url, true)
        || public.agent_archive_sha256.len() != 64
        || !public
            .agent_archive_sha256
            .bytes()
            .all(|c| c.is_ascii_hexdigit())
        || !path(&public.kv_mount)
        || !path(&public.kv_prefix)
        || !public.ca_pem.contains("-----BEGIN CERTIFICATE-----")
        || public.ca_pem.contains("PRIVATE KEY")
        || !public_ssh(&public.ssh_user_ca)
        || !public_ssh(&public.bootstrap_authorized_key)
        || request
            .secret_paths
            .iter()
            .any(|secret| secret.mount != public.kv_mount || !path(&secret.path))
        || request
            .ssh_principals
            .iter()
            .any(|principal| !matches!(principal.as_str(), "ops" | "admin" | "root"))
    {
        return Err(invalid(
            "public guest installation facts are invalid or outside approved paths",
        ));
    }
    Ok(())
}

fn template(contents: &str, destination: &str) -> Result<String> {
    Ok(format!(
        "template {{\n  contents = {}\n  destination = {}\n  perms = \"0600\"\n  backup = false\n  error_on_missing_key = true\n  exec {{\n    command = [\"/usr/local/libexec/xenkeep-enroll\", \"reload\"]\n    timeout = \"180s\"\n  }}\n}}\n",
        hcl(contents)?,
        hcl(destination)?,
    ))
}

/// Render only after enrollment issuance, never during plan/dry-run. Requires a Debian cloud-init
/// template with Python 3, systemd, CA trust and outbound verified HTTPS to the approved archive.
/// The returned bytes contain the intentionally delegated single-use wrapper, not a machine SecretID.
pub fn render_cloud_init(
    request: &EnrollmentRequest,
    enrollment: &MachineEnrollment,
    public: &GuestPublicConfig,
) -> Result<SecretValue> {
    validate(request, enrollment, public)?;
    let config = GuestConfig {
        backend_addr: public.backend_addr.trim_end_matches('/'),
        agent_archive_url: &public.agent_archive_url,
        agent_archive_sha256: &public.agent_archive_sha256,
        wrapping_creation_path: &enrollment.wrapping_creation_path,
        ledger_path: format!(
            "{}/data/{}/state/vms/{}",
            public.kv_mount, public.kv_prefix, request.request_marker
        ),
        reload_services: public
            .reload_services
            .iter()
            .map(|service| service.unit())
            .collect(),
        reload_unit: public.reload_unit.as_deref(),
    };
    let keycloak_admin_path = format!("{}/keycloak/admin", public.kv_prefix);
    let mut templates = String::new();
    for (index, secret) in request.secret_paths.iter().enumerate() {
        if secret.mount == public.kv_mount && secret.path == keycloak_admin_path {
            continue;
        }
        templates.push_str(&template(
            &format!(
                "{{{{ with secret \"{}/data/{}\" }}}}{{{{ .Data.data | toJSON }}}}{{{{ end }}}}",
                secret.mount, secret.path
            ),
            &format!("/var/lib/xenkeep/rendered/secret-{index}.json"),
        )?);
    }
    let service_secret =
        |suffix: &str| format!("{}/data/{}/{suffix}", public.kv_mount, public.kv_prefix);
    if public
        .reload_services
        .iter()
        .any(|service| matches!(service, GuestService::Keycloak))
    {
        templates.push_str(&template(&format!("{{{{ with secret \"{}\" }}}}KC_DB_PASSWORD={{{{ .Data.data.password }}}}\\n{{{{ end }}}}", service_secret("keycloak/db")), "/etc/keycloak/database.env")?);
        if request
            .secret_paths
            .iter()
            .any(|secret| secret.mount == public.kv_mount && secret.path == keycloak_admin_path)
        {
            templates.push_str(&template(
                &format!(
                    "{{{{ with secret \"{}\" }}}}{{{{ .Data.data | toJSON }}}}{{{{ end }}}}",
                    service_secret("keycloak/admin")
                ),
                "/var/lib/xenkeep/rendered/keycloak-bootstrap.json",
            )?);
        }
    }
    if public
        .reload_services
        .iter()
        .any(|service| matches!(service, GuestService::Grafana))
    {
        templates.push_str(&template(&format!("{{{{ with secret \"{}\" }}}}GF_SECURITY_ADMIN_USER={{{{ .Data.data.username }}}}\\nGF_SECURITY_ADMIN_PASSWORD={{{{ .Data.data.password }}}}\\n{{{{ end }}}}", service_secret("grafana/admin")), "/etc/grafana/secret.env")?);
        templates.push_str(&template(&format!("{{{{ with secret \"{}\" }}}}GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET={{{{ .Data.data.client_secret }}}}\\n{{{{ end }}}}", service_secret("keycloak/clients/grafana")), "/etc/grafana/oauth.env")?);
    }
    // `secret` uses PKI validTo to renew before expiry, including after an Agent restart.
    let alt_names = if request.alt_names.is_empty() {
        String::new()
    } else {
        format!(" \"alt_names={}\"", request.alt_names.join(","))
    };
    templates.push_str(&template(
        &format!(
            "{{{{ with secret \"pki_int/issue/{}\" \"common_name={}\"{} \"ttl=1h\" }}}}{{{{ .Data | toJSON }}}}{{{{ end }}}}",
            crate::model::machine_role(&request.vm_name),
            request.fqdn,
            alt_names
        ),
        "/var/lib/xenkeep/tls/issuance.json",
    )?);
    let agent = AGENT_CONFIG
        .replace("@@BACKEND_ADDR@@", &hcl(config.backend_addr)?)
        .replace("@@TEMPLATES@@", &templates);
    let wrapper = std::str::from_utf8(enrollment.wrapping_token.expose_at_transport_boundary())
        .map_err(|_| invalid("wrapping token encoding is invalid"))?;
    let mut files = vec![
        WriteFile::new("/etc/xenkeep/guest.json", "0600", json(&config)?),
        WriteFile::new("/etc/xenkeep/backend-ca.pem", "0644", &public.ca_pem),
        WriteFile::new("/etc/xenkeep/agent.hcl", "0600", agent),
        WriteFile::new("/var/lib/xenkeep/role-id", "0600", &enrollment.role_id),
        WriteFile::new("/var/lib/xenkeep/wrapping-token", "0600", wrapper),
        WriteFile::new("/usr/local/libexec/xenkeep-enroll", "0700", GUEST_SCRIPT),
        WriteFile::new("/etc/ssh/trusted-user-ca.pub", "0644", &public.ssh_user_ca),
        WriteFile::new(
            "/etc/ssh/sshd_config.d/40-xenkeep.conf",
            "0644",
            "TrustedUserCAKeys /etc/ssh/trusted-user-ca.pub\nAuthorizedPrincipalsFile /etc/ssh/auth_principals/%u\nPermitRootLogin prohibit-password\n",
        ),
        WriteFile::new(
            "/etc/systemd/system/xenkeep-enroll.service",
            "0644",
            ENROLL_SERVICE,
        ),
        WriteFile::new(
            "/etc/systemd/system/xenkeep-agent.service",
            "0644",
            AGENT_SERVICE,
        ),
        WriteFile::new(
            "/etc/systemd/system/xenkeep-register.service",
            "0644",
            REGISTER_SERVICE,
        ),
        WriteFile::new(
            "/etc/systemd/system/xenkeep-register.timer",
            "0644",
            REGISTER_TIMER,
        ),
    ];
    if !public.reload_services.is_empty() {
        for (name, content, permissions) in [
            (
                "xenkeep-idp",
                include_str!("../../../assets/idp-install.sh"),
                "0700",
            ),
            (
                "xenkeep-obs",
                include_str!("../../../assets/obs-install.sh"),
                "0700",
            ),
            (
                "deployment.py",
                include_str!("../../../assets/deployment.py"),
                "0600",
            ),
            (
                "postgresql-bootstrap.sh",
                include_str!("../../../assets/postgresql-bootstrap.sh"),
                "0700",
            ),
            (
                "postgresql-recovery.py",
                include_str!("../../../assets/postgresql-recovery.py"),
                "0700",
            ),
            (
                "keycloak.service",
                include_str!("../../../assets/keycloak.service"),
                "0600",
            ),
            (
                "postgresql-xcp.service",
                include_str!("../../../assets/postgresql-xcp.service"),
                "0600",
            ),
            (
                "caddy.service",
                include_str!("../../../assets/caddy.service"),
                "0600",
            ),
            (
                "proxy.conf",
                include_str!("../../../assets/proxy.conf"),
                "0600",
            ),
            (
                "access-reconcile.py",
                include_str!("../../../assets/access-reconcile.py"),
                "0700",
            ),
            (
                "access-reconcile.service",
                include_str!("../../../assets/access-reconcile.service"),
                "0600",
            ),
            (
                "access-reconcile.timer",
                include_str!("../../../assets/access-reconcile.timer"),
                "0600",
            ),
            (
                "prometheus.yml",
                include_str!("../../../assets/prometheus.yml"),
                "0600",
            ),
            (
                "loki.yaml",
                include_str!("../../../assets/loki.yaml"),
                "0600",
            ),
            (
                "alloy.conf",
                include_str!("../../../assets/alloy.conf"),
                "0600",
            ),
            (
                "versions.lock.yaml",
                include_str!("../../../versions.lock.yaml"),
                "0600",
            ),
        ] {
            files.push(WriteFile::new(
                &format!("/usr/local/libexec/{name}"),
                permissions,
                content,
            ));
        }
        files.push(WriteFile::new("/etc/sudoers.d/xenkeep-identity", "0440", format!("{} ALL=(root) NOPASSWD: /usr/local/libexec/xenkeep-idp \"\", /usr/local/libexec/xenkeep-obs \"\", /usr/local/libexec/postgresql-recovery.py backup-db, /usr/local/libexec/postgresql-recovery.py backup-globals, /usr/local/libexec/postgresql-recovery.py check-empty, /usr/local/libexec/postgresql-recovery.py restore\n", public.management_user)));
    }
    for principal in ["ops", "admin", "root"] {
        files.push(WriteFile::new(
            &format!("/etc/ssh/auth_principals/{principal}"),
            "0644",
            if request.ssh_principals.iter().any(|item| item == principal) {
                format!("{principal}\n")
            } else {
                String::new()
            },
        ));
    }
    let cloud = CloudInit {
        hostname: &request.vm_name,
        fqdn: &request.fqdn,
        manage_etc_hosts: true,
        ssh_deletekeys: true,
        ssh_genkeytypes: ["ed25519", "rsa"],
        ssh_authorized_keys: [&public.bootstrap_authorized_key],
        users: vec![
            serde_json::json!("default"),
            serde_json::json!({"name":"ops", "lock_passwd":true, "shell":"/bin/bash"}),
            serde_json::json!({"name":"admin", "lock_passwd":true, "shell":"/bin/bash"}),
        ],
        write_files: files,
        runcmd: vec![
            vec![
                "/usr/bin/install",
                "-d",
                "-m",
                "0700",
                "/var/lib/xenkeep",
                "/var/lib/xenkeep/tls",
                "/var/lib/xenkeep/rendered",
            ],
            vec!["/usr/bin/systemctl", "daemon-reload"],
            vec![
                "/usr/bin/systemctl",
                "enable",
                "--now",
                "xenkeep-enroll.service",
            ],
            vec![
                "/usr/bin/systemctl",
                "enable",
                "--now",
                "xenkeep-agent.service",
            ],
            vec![
                "/usr/bin/systemctl",
                "enable",
                "--now",
                "xenkeep-register.timer",
            ],
            vec!["/usr/bin/systemctl", "reload", "ssh.service"],
        ],
    };
    // JSON is a YAML subset; cloud-init handles these bytes without any shell interpolation.
    let mut document = b"#cloud-config\n".to_vec();
    serde_json::to_writer(&mut document, &cloud)
        .map_err(|_| invalid("cannot encode guest cloud-init"))?;
    Ok(SecretValue::new(document))
}

/// Render management-address-only TLS listeners; install alongside the restricted service below.
pub fn render_openbao_config(
    address: IpAddr,
    management_cidr: &str,
    node_id: &str,
) -> Result<String> {
    let network: ipnet::IpNet = management_cidr
        .parse()
        .map_err(|_| invalid("invalid management CIDR"))?;
    if network.prefix_len() == 0
        || address.is_unspecified()
        || address.is_multicast()
        || !network.contains(&address)
        || !segment(node_id)
    {
        return Err(invalid(
            "OpenBao listener must belong to its management network with a safe node ID",
        ));
    }
    let endpoint = |port| std::net::SocketAddr::new(address, port).to_string();
    Ok(SERVER_CONFIG
        .replace(
            "@@API_ADDR@@",
            &hcl(&format!("https://{}", endpoint(8200)))?,
        )
        .replace(
            "@@CLUSTER_ADDR@@",
            &hcl(&format!("https://{}", endpoint(8201)))?,
        )
        .replace("@@LISTEN_ADDR@@", &hcl(&endpoint(8200))?)
        .replace("@@CLUSTER_LISTEN_ADDR@@", &hcl(&endpoint(8201))?)
        .replace("@@NODE_ID@@", &hcl(node_id)?))
}

/// systemd cgroup IP policy restricts both API and cluster ports to the management network.
/// The installer must additionally install the ingress firewall before starting the server.
pub fn render_openbao_service(management_cidr: &str) -> Result<String> {
    let network: ipnet::IpNet = management_cidr
        .parse()
        .map_err(|_| invalid("invalid management CIDR"))?;
    if network.prefix_len() == 0 {
        return Err(invalid(
            "OpenBao management network cannot allow the entire Internet",
        ));
    }
    Ok(SERVER_SERVICE.replace("@@MANAGEMENT_CIDR@@", &network.to_string()))
}

const ENROLL_SERVICE: &str = "[Unit]\nDescription=One-shot wrapped machine enrollment\nWants=network-online.target\nAfter=network-online.target\nBefore=xenkeep-agent.service\n[Service]\nType=oneshot\nExecStart=/usr/local/libexec/xenkeep-enroll install\nRemainAfterExit=true\nUMask=0077\nTimeoutStartSec=180\n[Install]\nWantedBy=multi-user.target\n";
const AGENT_SERVICE: &str = "[Unit]\nDescription=Machine secrets and certificate Agent\nRequires=xenkeep-enroll.service\nAfter=xenkeep-enroll.service network-online.target\nWants=network-online.target\n[Service]\nType=simple\nUser=root\nExecStart=/usr/local/bin/bao agent -config=/etc/xenkeep/agent.hcl -log-level=error\nRestart=on-failure\nRestartSec=5\nRuntimeDirectory=xenkeep\nRuntimeDirectoryMode=0700\nUMask=0077\nStandardOutput=null\nStandardError=null\n[Install]\nWantedBy=multi-user.target\n";
const REGISTER_SERVICE: &str = "[Unit]\nDescription=Record current machine revocation handles\nAfter=xenkeep-agent.service\n[Service]\nType=oneshot\nExecStart=/usr/local/libexec/xenkeep-enroll register\nUMask=0077\nTimeoutStartSec=90\n";
const REGISTER_TIMER: &str = "[Unit]\nDescription=Reconcile machine revocation handles\n[Timer]\nOnBootSec=15\nOnUnitActiveSec=15\nUnit=xenkeep-register.service\n[Install]\nWantedBy=timers.target\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeploymentId, SecretPath, WrappingTokenAccessor};
    use std::{process::Command, time::Duration};

    fn fixture() -> (EnrollmentRequest, MachineEnrollment, GuestPublicConfig) {
        let deployment = DeploymentId("lab-deployment".into());
        let marker = crate::model::enrollment_marker(&deployment, "app01");
        let request = EnrollmentRequest {
            deployment,
            request_marker: marker.clone(),
            vm_name: "app01".into(),
            fqdn: "app01.lab.internal".into(),
            alt_names: Vec::new(),
            management_cidr: "192.0.2.0/24".parse().unwrap(),
            secret_paths: vec![SecretPath {
                mount: "custom-kv".into(),
                path: "custom-prefix/vms/app01/db".into(),
            }],
            ssh_principals: vec!["ops".into()],
        };
        let enrollment = MachineEnrollment {
            request_marker: marker.clone(),
            role_id: "public-role-id".into(),
            wrapping_token: SecretValue::new(b"single-use-wrapper".to_vec()),
            wrapping_accessor: WrappingTokenAccessor("wrapper-accessor-not-a-SecretID".into()),
            wrapping_creation_path: format!(
                "auth/approle/role/{}/secret-id",
                crate::model::machine_role("app01")
            ),
            expires_in: Duration::from_secs(600),
        };
        let public = GuestPublicConfig {
            backend_addr: "https://bao.lab.internal:8200".into(),
            ca_pem: "-----BEGIN CERTIFICATE-----\npublic-ca\n-----END CERTIFICATE-----".into(),
            ssh_user_ca: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIpublicCA".into(),
            bootstrap_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIbreakglass".into(),
            agent_archive_url: "https://github.com/openbao/openbao/releases/download/v2.7.3/openbao_2.7.3_linux_amd64.tar.gz".into(),
            agent_archive_sha256: "131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd".into(),
            kv_mount: "custom-kv".into(),
            kv_prefix: "custom-prefix".into(),
            reload_services: vec![],
            reload_unit: None,
            management_user: "operator".into(),
        };
        (request, enrollment, public)
    }

    fn document(secret: &SecretValue) -> serde_json::Value {
        serde_json::from_slice(&secret.expose_at_transport_boundary()["#cloud-config\n".len()..])
            .unwrap()
    }

    fn python_case(case: &str) {
        // Execute the asset's actual pure validation/enrollment functions, without main or a guest.
        let python = GUEST_SCRIPT
            .split_once("<<'PY'\n")
            .unwrap()
            .1
            .split_once("\ntry:\n    main()")
            .unwrap()
            .0;
        let output = Command::new("python3")
            .arg("-c")
            .arg(format!("{python}\n{case}"))
            .output()
            .expect("Python 3 is required for guest asset regression tests");
        assert!(
            output.status.success(),
            "guest validation failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn rejects_wrong_identity_path_expired_and_empty_wrappers() {
        let (request, mut enrollment, public) = fixture();
        enrollment.wrapping_creation_path = "auth/approle/role/other/secret-id".into();
        assert!(render_cloud_init(&request, &enrollment, &public).is_err());
        enrollment.wrapping_creation_path = format!(
            "auth/approle/role/{}/secret-id",
            crate::model::machine_role(&request.vm_name)
        );
        enrollment.expires_in = Duration::ZERO;
        assert!(render_cloud_init(&request, &enrollment, &public).is_err());
        enrollment.expires_in = Duration::from_secs(600);
        enrollment.wrapping_token = SecretValue::new(Vec::new());
        assert!(render_cloud_init(&request, &enrollment, &public).is_err());
        let error = render_cloud_init(&request, &enrollment, &public).unwrap_err();
        assert!(!format!("{error:?}").contains("single-use-wrapper"));
    }
    #[test]
    fn certificate_template_requests_public_alt_names() {
        let (mut request, enrollment, public) = fixture();
        request.alt_names = vec!["sso.lab.internal".into()];
        let cloud = render_cloud_init(&request, &enrollment, &public).unwrap();
        let files = document(&cloud)["write_files"].as_array().unwrap().clone();
        let agent = files
            .iter()
            .find(|file| file["path"] == "/etc/xenkeep/agent.hcl")
            .unwrap();
        assert!(
            agent["content"]
                .as_str()
                .unwrap()
                .contains("alt_names=sso.lab.internal")
        );
    }
    #[test]
    fn bootstrap_template_requires_the_admin_secret_path() {
        for include_admin in [false, true] {
            let (mut request, enrollment, mut public) = fixture();
            public.reload_services = vec![GuestService::Keycloak];
            if include_admin {
                request.secret_paths.push(SecretPath {
                    mount: public.kv_mount.clone(),
                    path: format!("{}/keycloak/admin", public.kv_prefix),
                });
            }
            let cloud = render_cloud_init(&request, &enrollment, &public).unwrap();
            let cloud_document = document(&cloud);
            let files = cloud_document["write_files"].as_array().unwrap();
            let agent = files
                .iter()
                .find(|file| file["path"] == "/etc/xenkeep/agent.hcl")
                .unwrap();
            assert_eq!(
                agent["content"]
                    .as_str()
                    .unwrap()
                    .matches("custom-kv/data/custom-prefix/keycloak/admin")
                    .count(),
                if include_admin { 1 } else { 0 }
            );
            let agent_hcl = agent["content"].as_str().unwrap();
            assert!(agent_hcl.contains("destination = \"/etc/keycloak/database.env\""));
            assert_eq!(
                agent_hcl.contains(
                    "destination = \"/var/lib/xenkeep/rendered/keycloak-bootstrap.json\""
                ),
                include_admin
            );
        }
    }

    #[test]
    fn structured_cloud_init_keeps_metacharacters_out_of_commands() {
        let (request, mut enrollment, mut public) = fixture();
        let wrapper = "wrapper\"';$(touch${IFS}/tmp/not-executed)`id`";
        enrollment.wrapping_token = SecretValue::new(wrapper.as_bytes().to_vec());
        public
            .bootstrap_authorized_key
            .push_str(" operator';$(touch /tmp/not-executed)");
        public.reload_unit = Some("app.service".into());
        let rendered = render_cloud_init(&request, &enrollment, &public).unwrap();
        let cloud = document(&rendered);
        assert_eq!(
            cloud["ssh_authorized_keys"][0],
            public.bootstrap_authorized_key
        );
        let files = cloud["write_files"].as_array().unwrap();
        let wrapper_file = files
            .iter()
            .find(|file| file["path"] == "/var/lib/xenkeep/wrapping-token")
            .unwrap();
        assert_eq!(wrapper_file["content"], wrapper);
        assert_eq!(wrapper_file["permissions"], "0600");
        for command in cloud["runcmd"].as_array().unwrap() {
            assert!(
                !command
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|arg| arg.as_str().unwrap().contains("not-executed"))
            );
        }
        let guest = files
            .iter()
            .find(|file| file["path"] == "/etc/xenkeep/guest.json")
            .unwrap();
        let config: serde_json::Value =
            serde_json::from_str(guest["content"].as_str().unwrap()).unwrap();
        assert_eq!(config["reload_unit"], "app.service");
        assert_eq!(
            config["ledger_path"],
            format!(
                "custom-kv/data/custom-prefix/state/vms/{}",
                request.request_marker
            )
        );
        assert!(
            files
                .iter()
                .all(|file| file["path"] != "/var/lib/xenkeep/secret-id")
        );
    }

    #[test]
    fn guest_rejects_wrong_path_expiry_and_single_use_machine_credentials() {
        python_case(
            r#"
expected = 'auth/approle/role/vm-test/secret-id'
now = datetime.datetime.now(datetime.timezone.utc)
good = {'creation_path': expected, 'creation_ttl': 600, 'creation_time': now.isoformat()}
validate_lookup(good, expected)
for bad in [dict(good, creation_path='auth/other'), dict(good, creation_ttl=0), dict(good, creation_time=(now-datetime.timedelta(seconds=601)).isoformat()), {}]:
    try:
        validate_lookup(bad, expected)
        raise AssertionError('invalid wrapping metadata accepted')
    except Incident:
        pass
valid = {'secret_id': 'durable-machine-id', 'secret_id_accessor': 'secretid-accessor', 'secret_id_num_uses': 0, 'secret_id_ttl': 0}
validate_secret(valid)
for bad in [{}, dict(valid, secret_id=''), dict(valid, secret_id_num_uses=1), dict(valid, secret_id_ttl=600), dict(valid, secret_id_num_uses=False)]:
    try:
        validate_secret(bad)
        raise AssertionError('non-durable or missing credential accepted')
    except Incident:
        pass
"#,
        );
    }

    #[test]
    fn guest_commits_durable_secretid_and_never_replays_ambiguous_unwrap() {
        python_case(
            r#"
os.umask(0o077)
with tempfile.TemporaryDirectory() as directory:
    BASE = pathlib.Path(directory)
    (BASE/'wrapping-token').write_text('single-use-wrapper')
    calls = []
    cfg = {'wrapping_creation_path': 'auth/approle/role/vm-test/secret-id'}
    def request(cfg, path, token, body=None, method=None):
        calls.append(path)
        if path == 'sys/wrapping/lookup':
            return {'data': {'creation_path': cfg['wrapping_creation_path'], 'creation_ttl': 600, 'creation_time': datetime.datetime.now(datetime.timezone.utc).isoformat()}}
        return {'data': {'secret_id': 'durable-id', 'secret_id_accessor': 'separate-accessor', 'secret_id_num_uses': 0, 'secret_id_ttl': 0}}
    enroll(cfg)
    assert (BASE/'secret-id').read_text() == 'durable-id'
    assert (BASE/'secret-id').stat().st_mode & 0o777 == 0o600
    assert (BASE/'secret-id-accessor').read_text() == 'separate-accessor'
    assert not (BASE/'wrapping-token').exists()
    assert calls == ['sys/wrapping/lookup', 'sys/wrapping/unwrap']
    enroll(cfg)
    assert calls == ['sys/wrapping/lookup', 'sys/wrapping/unwrap']
with tempfile.TemporaryDirectory() as directory:
    BASE = pathlib.Path(directory)
    (BASE/'wrapping-token').write_text('single-use-wrapper')
    unwraps = []
    def request(cfg, path, token, body=None, method=None):
        if path == 'sys/wrapping/lookup':
            return {'data': {'creation_path': cfg['wrapping_creation_path'], 'creation_ttl': 600, 'creation_time': datetime.datetime.now(datetime.timezone.utc).isoformat()}}
        unwraps.append(path)
        raise Incident('ambiguous timeout')
    for attempt in range(2):
        try:
            enroll(cfg)
            raise AssertionError('ambiguous unwrap accepted')
        except Incident:
            pass
    assert unwraps == ['sys/wrapping/unwrap']
    assert not (BASE/'secret-id').exists()
"#,
        );
    }

    #[test]
    fn server_rejects_public_bind_and_unsafe_node_identity() {
        assert!(
            render_openbao_config("0.0.0.0".parse().unwrap(), "192.0.2.0/24", "infra01").is_err()
        );
        assert!(
            render_openbao_config("192.0.2.10".parse().unwrap(), "192.0.2.0/24", "bad\"node")
                .is_err()
        );
        assert!(render_openbao_service("0.0.0.0/0").is_err());
        let config =
            render_openbao_config("192.0.2.10".parse().unwrap(), "192.0.2.0/24", "infra01")
                .unwrap();
        assert!(config.contains("https://192.0.2.10:8200"));
    }
}
