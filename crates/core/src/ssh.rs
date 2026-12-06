//! Restricted, strict-host-key management transport. Remote commands are fixed literals.
use crate::{Error, Result, config::ManagementConfig};
use std::{
    fs,
    io::{Read, Write},
    net::IpAddr,
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

pub fn request_nonce() -> Result<String> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Transport("operating-system randomness unavailable".into()))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn validate_public_key(key: &str) -> Result<()> {
    let fields: Vec<_> = key.split_whitespace().collect();
    if key.contains(['\n', '\r'])
        || fields.len() < 2
        || fields.len() > 3
        || !matches!(
            fields[0],
            "ssh-ed25519"
                | "ssh-rsa"
                | "ecdsa-sha2-nistp256"
                | "ecdsa-sha2-nistp384"
                | "ecdsa-sha2-nistp521"
        )
        || fields[1].is_empty()
        || !fields[1]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
    {
        return Err(Error::InvalidConfig(
            "invalid bootstrap SSH public key".into(),
        ));
    }
    Ok(())
}

fn identity(config: &ManagementConfig) -> Result<NamedTempFile> {
    let entry = keyring::Entry::new("xenkeep", &config.identity_ref).map_err(|_| {
        Error::Forbidden("OS credential store unavailable for management SSH identity".into())
    })?;
    let bytes = entry.get_secret().map_err(|_| Error::Forbidden("management SSH identity missing from OS credential store; import the private key under management.identity_ref".into()))?;
    let mut file = NamedTempFile::new().map_err(|_| {
        Error::Transport("cannot create private SSH identity temporary file".into())
    })?;
    file.write_all(&bytes)
        .map_err(|_| Error::Transport("cannot write private SSH identity".into()))?;
    Ok(file)
}

pub async fn bootstrap_public_key(config: &ManagementConfig) -> Result<String> {
    let identity = identity(config)?;
    let mut command = Command::new("ssh-keygen");
    command
        .args(["-y", "-P", "", "-f"])
        .arg(identity.path())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = timeout(Duration::from_secs(10), command.output())
        .await
        .map_err(|_| Error::Timeout("deriving bootstrap SSH public key".into()))?
        .map_err(|_| Error::Transport("cannot invoke ssh-keygen".into()))?;
    if !output.status.success() {
        return Err(Error::Forbidden("cannot derive public key from credential-store SSH identity; encrypted keys require an unlocked supported SSH agent".into()));
    }
    let key = String::from_utf8(output.stdout)
        .map_err(|_| Error::Transport("invalid ssh-keygen output".into()))?;
    let key = key.trim().to_owned();
    validate_public_key(&key)?;
    Ok(key)
}

/// Ephemeral ed25519 host key material for one newly created guest.
pub struct HostKey {
    pub private: crate::SecretValue,
    pub public: String,
}

pub async fn generate_host_key(alias: &str) -> Result<HostKey> {
    let directory = tempfile::tempdir()
        .map_err(|_| Error::Transport("cannot create temporary SSH host-key directory".into()))?;
    let path = directory.path().join("key");
    let mut command = Command::new("ssh-keygen");
    command
        .args(["-q", "-t", "ed25519", "-N", "", "-C", alias, "-f"])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = timeout(Duration::from_secs(10), command.output())
        .await
        .map_err(|_| Error::Timeout("generating ed25519 SSH host key".into()))?
        .map_err(|_| Error::Transport("cannot invoke ssh-keygen".into()))?;
    if !output.status.success() {
        return Err(Error::Transport(
            "ssh-keygen failed to create host key".into(),
        ));
    }
    let private = fs::read(&path)
        .map_err(|_| Error::Transport("cannot read generated SSH host key".into()))?;
    let public = fs::read_to_string(path.with_extension("pub"))
        .map_err(|_| Error::Transport("cannot read generated SSH host public key".into()))?;
    let public = public.trim().to_owned();
    validate_public_key(&public)?;
    if !public.starts_with("ssh-ed25519 ") {
        return Err(Error::Transport(
            "ssh-keygen returned a non-ed25519 host key".into(),
        ));
    }
    Ok(HostKey {
        private: crate::SecretValue::new(private),
        public,
    })
}

pub fn pin_host_key(known_hosts: &Path, alias: &str, public: &str) -> Result<()> {
    let fields: Vec<_> = public.split_whitespace().collect();
    if alias.is_empty()
        || alias.contains([',', '\n', '\r', ' ', '\t'])
        || validate_public_key(public).is_err()
        || fields.first() != Some(&"ssh-ed25519")
    {
        return Err(Error::InvalidConfig("invalid ed25519 host-key pin".into()));
    }
    let existing = match fs::symlink_metadata(known_hosts) {
        Ok(metadata) if metadata.file_type().is_file() => fs::read_to_string(known_hosts)
            .map_err(|_| Error::Transport("cannot read management known_hosts".into()))?,
        Ok(_) => {
            return Err(Error::Forbidden(
                "management known_hosts must be a regular file".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(_) => {
            return Err(Error::Transport(
                "cannot inspect management known_hosts".into(),
            ));
        }
    };
    let mut updated = String::new();
    for line in existing.split_inclusive('\n') {
        if line
            .split_whitespace()
            .next()
            .is_some_and(|hosts| hosts.split(',').any(|host| host == alias))
        {
            continue;
        }
        updated.push_str(line);
    }
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(&format!("{alias} {} {}\n", fields[0], fields[1]));
    let parent = known_hosts
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent)
        .map_err(|_| Error::Transport("cannot stage management known_hosts update".into()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::Transport("cannot protect staged known_hosts update".into()))?;
    }
    temporary
        .write_all(updated.as_bytes())
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| Error::Transport("cannot synchronize management known_hosts update".into()))?;
    temporary
        .persist(known_hosts)
        .map_err(|_| Error::Transport("cannot publish management known_hosts update".into()))?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| {
            Error::AmbiguousOutcome(
                "known_hosts was updated but directory synchronization failed".into(),
            )
        })?;
    Ok(())
}

pub fn with_host_key(cloud_init: &crate::SecretValue, key: &HostKey) -> Result<crate::SecretValue> {
    let yaml = cloud_init
        .expose_at_transport_boundary()
        .strip_prefix(b"#cloud-config\n")
        .ok_or_else(|| Error::InvalidConfig("cloud-init header is missing".into()))?;
    let mut value: serde_json::Value = serde_yaml::from_slice(yaml)
        .map_err(|_| Error::InvalidConfig("invalid cloud-init data".into()))?;
    let private = std::str::from_utf8(key.private.expose_at_transport_boundary())
        .map_err(|_| Error::InvalidConfig("invalid generated SSH host key".into()))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| Error::InvalidConfig("cloud-init data must be a mapping".into()))?;
    object.insert(
        "ssh_keys".into(),
        serde_json::json!({"ed25519_private": private, "ed25519_public": key.public}),
    );
    object.insert("ssh_deletekeys".into(), serde_json::json!(false));
    object.remove("ssh_genkeytypes");
    let yaml = serde_json::to_vec(&value)
        .map_err(|_| Error::InvalidConfig("cannot encode cloud-init data".into()))?;
    let mut encoded = b"#cloud-config\n".to_vec();
    encoded.extend(yaml);
    Ok(crate::SecretValue::new(encoded))
}
fn verified_hosts(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| Error::Forbidden("verified management known_hosts file is required".into()))?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(Error::Forbidden(
            "known_hosts must be a nonempty regular verified file".into(),
        ));
    }
    Ok(())
}

struct RequestLimits {
    max_input: usize,
    max_output: usize,
    deadline: Duration,
}

async fn management_request(
    config: &ManagementConfig,
    host: &str,
    host_alias: &str,
    command_line: &str,
    input: &[&[u8]],
    limits: RequestLimits,
) -> Result<Output> {
    let input_len = input
        .iter()
        .try_fold(0usize, |total, part| total.checked_add(part.len()))
        .ok_or_else(|| Error::InvalidConfig("management SSH request size overflow".into()))?;
    if input_len > limits.max_input {
        return Err(Error::InvalidConfig(
            "management SSH request exceeds limit".into(),
        ));
    }
    verified_hosts(&config.known_hosts)?;
    if host.starts_with('-') || host_alias.starts_with('-') || config.user.starts_with('-') {
        return Err(Error::InvalidConfig("invalid SSH target".into()));
    }
    let identity = identity(config)?;
    let mut command = Command::new("ssh");
    command
        .args([
            "-F",
            "/dev/null",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "ConnectTimeout=10",
        ])
        .arg("-o")
        .arg(format!(
            "UserKnownHostsFile={}",
            config.known_hosts.display()
        ))
        .arg("-o")
        .arg(format!("HostKeyAlias={host_alias}"))
        .arg("-i")
        .arg(identity.path())
        .arg("-l")
        .arg(&config.user)
        .arg("--")
        .arg(host)
        .arg(command_line)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .map_err(|_| Error::Transport("cannot invoke management SSH".into()))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::Transport("SSH stdin unavailable".into()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Transport("SSH stdout unavailable".into()))?;
    let exchange = async {
        for part in input {
            stdin
                .write_all(part)
                .await
                .map_err(|_| Error::Transport("management SSH input failed".into()))?;
        }
        stdin
            .shutdown()
            .await
            .map_err(|_| Error::Transport("management SSH input close failed".into()))?;
        drop(stdin);

        let mut output = Vec::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = stdout
                .read(&mut buffer)
                .await
                .map_err(|_| Error::Transport("management SSH output failed".into()))?;
            if read == 0 {
                break;
            }
            if output
                .len()
                .checked_add(read)
                .is_none_or(|length| length > limits.max_output)
            {
                let _ = child.kill().await;
                return Err(Error::InvalidConfig(
                    "management SSH response exceeds limit".into(),
                ));
            }
            output.extend_from_slice(&buffer[..read]);
        }
        let status = child
            .wait()
            .await
            .map_err(|_| Error::Transport("management SSH failed".into()))?;
        Ok(Output {
            status,
            stdout: output,
            stderr: Vec::new(),
        })
    };
    timeout(limits.deadline, exchange).await.map_err(|_| {
        Error::AmbiguousOutcome("management SSH deadline; inspect remote state before retry".into())
    })?
}

const MAX_POSTGRES_DUMP: usize = 256 * 1024 * 1024;
const MAX_POSTGRES_GLOBALS: usize = 4 * 1024 * 1024;

fn postgres_restore_header(password: usize, globals: usize, dump: usize) -> Result<[u8; 31]> {
    if !(32..=256).contains(&password)
        || !(1..=MAX_POSTGRES_GLOBALS).contains(&globals)
        || !(1..=MAX_POSTGRES_DUMP).contains(&dump)
    {
        return Err(Error::InvalidConfig(
            "invalid PostgreSQL restore payload size".into(),
        ));
    }
    let mut header = [0u8; 31];
    header[..7].copy_from_slice(b"XCPPG1\0");
    header[7..15].copy_from_slice(&(password as u64).to_be_bytes());
    header[15..23].copy_from_slice(&(globals as u64).to_be_bytes());
    header[23..31].copy_from_slice(&(dump as u64).to_be_bytes());
    Ok(header)
}

fn helper_result(output: Output) -> Result<Vec<u8>> {
    match output.status.code() {
        Some(0) => Ok(output.stdout),
        Some(3) => Err(Error::Conflict("remote installer refused a state transition".into())),
        Some(4) => Err(Error::InvalidConfig("remote installer rejected its structured request".into())),
        _ => Err(Error::Transport("verified management SSH failed; check host identity, credential custody and restricted sudo rule".into())),
    }
}

pub async fn dns_request(
    config: &ManagementConfig,
    host: &str,
    host_alias: &str,
    input: &[u8],
) -> Result<Vec<u8>> {
    let output = management_request(
        config,
        host,
        host_alias,
        "sudo -n /usr/local/sbin/xenkeep-dns-manager",
        &[input],
        RequestLimits {
            max_input: 1024 * 1024,
            max_output: 4 * 1024 * 1024,
            deadline: Duration::from_secs(30),
        },
    )
    .await?;
    helper_result(output)
}

/// Install OpenBao through the single no-argument sudo command and a private, bounded stdin request.
pub async fn openbao_install_request(
    config: &ManagementConfig,
    address: IpAddr,
    host_alias: &str,
    input: &[u8],
) -> Result<Vec<u8>> {
    if input.len() > 1024 * 1024 {
        return Err(Error::InvalidConfig(
            "OpenBao installer request exceeds limit".into(),
        ));
    }
    let output = management_request(
        config,
        &address.to_string(),
        host_alias,
        "sudo -n /usr/local/sbin/xenkeep-openbao-install",
        &[input],
        RequestLimits {
            max_input: 1024 * 1024,
            max_output: 1024 * 1024,
            deadline: Duration::from_secs(600),
        },
    )
    .await?;
    helper_result(output)
}

pub async fn postgresql_backup_db_request(
    config: &ManagementConfig,
    address: IpAddr,
    host_alias: &str,
) -> Result<Vec<u8>> {
    let output = management_request(
        config,
        &address.to_string(),
        host_alias,
        "sudo -n /usr/local/libexec/postgresql-recovery.py backup-db",
        &[],
        RequestLimits {
            max_input: 0,
            max_output: MAX_POSTGRES_DUMP,
            deadline: Duration::from_secs(3600),
        },
    )
    .await?;
    helper_result(output)
}

pub async fn postgresql_backup_globals_request(
    config: &ManagementConfig,
    address: IpAddr,
    host_alias: &str,
) -> Result<Vec<u8>> {
    let output = management_request(
        config,
        &address.to_string(),
        host_alias,
        "sudo -n /usr/local/libexec/postgresql-recovery.py backup-globals",
        &[],
        RequestLimits {
            max_input: 0,
            max_output: MAX_POSTGRES_GLOBALS,
            deadline: Duration::from_secs(300),
        },
    )
    .await?;
    helper_result(output)
}

pub async fn postgresql_check_empty_request(
    config: &ManagementConfig,
    address: IpAddr,
    host_alias: &str,
) -> Result<()> {
    let output = management_request(
        config,
        &address.to_string(),
        host_alias,
        "sudo -n /usr/local/libexec/postgresql-recovery.py check-empty",
        &[],
        RequestLimits {
            max_input: 0,
            max_output: 4096,
            deadline: Duration::from_secs(30),
        },
    )
    .await?;
    helper_result(output).map(|_| ())
}

pub async fn postgresql_restore_request(
    config: &ManagementConfig,
    address: IpAddr,
    host_alias: &str,
    password: &[u8],
    globals: &[u8],
    dump: &[u8],
) -> Result<()> {
    if !password
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(Error::InvalidConfig(
            "invalid Keycloak database password".into(),
        ));
    }
    let header = postgres_restore_header(password.len(), globals.len(), dump.len())?;
    let parts: [&[u8]; 4] = [&header, password, globals, dump];
    let output = management_request(
        config,
        &address.to_string(),
        host_alias,
        "sudo -n /usr/local/libexec/postgresql-recovery.py restore",
        &parts,
        RequestLimits {
            max_input: header.len() + password.len() + globals.len() + dump.len(),
            max_output: 4096,
            deadline: Duration::from_secs(3600),
        },
    )
    .await?;
    helper_result(output).map(|_| ())
}
/// Owns both the isolated CLI home and ephemeral SSH key material until the connection returns.
pub struct HumanSshSession {
    directory: tempfile::TempDir,
    pub token: crate::SecretValue,
    pub accessor: crate::TokenAccessor,
    pub public_key: String,
}

impl HumanSshSession {
    pub async fn login(config: &crate::Config, ca_pem: Option<&[u8]>) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::Builder::new()
            .prefix("xenkeep-ssh-")
            .tempdir()
            .map_err(|_| Error::Transport("cannot create private SSH directory".into()))?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::Transport("cannot protect SSH directory".into()))?;
        let executable = match config.secrets.kind {
            crate::config::SecretsKind::Openbao => "bao",
            crate::config::SecretsKind::Vault => "vault",
        };
        let lock: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../../../versions.lock.yaml"))
                .map_err(|_| Error::InvalidConfig("invalid tool version lock".into()))?;
        let component = if executable == "bao" {
            "openbao"
        } else {
            "vault-test"
        };
        let pinned = lock["components"][component]["version"]
            .as_str()
            .ok_or_else(|| {
                Error::UnsupportedCapability("OIDC helper has no exact version pin".into())
            })?;
        let version = timeout(
            Duration::from_secs(5),
            Command::new(executable)
                .arg("version")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| Error::Timeout("OIDC helper version".into()))?
        .map_err(|_| {
            Error::UnsupportedCapability("install the pinned bao/vault OIDC helper".into())
        })?;
        let version_text = std::str::from_utf8(&version.stdout).unwrap_or("");
        if !version.status.success()
            || !version_text
                .split_whitespace()
                .any(|word| word == format!("v{pinned}"))
        {
            return Err(Error::UnsupportedCapability(
                "installed OIDC helper does not match the exact reviewed version lock".into(),
            ));
        }
        let ca_file = directory.path().join("ca.pem");
        if let Some(ca) = ca_pem {
            std::fs::write(&ca_file, ca)
                .map_err(|_| Error::Transport("cannot stage OIDC public CA".into()))?;
        }
        let key = directory.path().join("identity");
        let generated = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status()
            .await
            .map_err(|_| Error::Transport("cannot generate ephemeral SSH identity".into()))?;
        if !generated.success() {
            return Err(Error::Transport(
                "ephemeral SSH key generation failed".into(),
            ));
        }
        let public_key = std::fs::read_to_string(key.with_extension("pub"))
            .map_err(|_| Error::Transport("cannot read ephemeral public key".into()))?;
        let mut login = Command::new(executable);
        login
            .args([
                "login",
                "-method=oidc",
                "-path=oidc",
                "-no-store",
                "-format=json",
            ])
            .arg(format!("-address={}", config.secrets.addr))
            .args([
                "role=infrastructure",
                "listenaddress=127.0.0.1",
                "port=8250",
                "callbackhost=localhost",
            ])
            .env("HOME", directory.path())
            .env("BAO_CONFIG_PATH", directory.path().join("absent"))
            .env("VAULT_CONFIG_PATH", directory.path().join("absent"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for name in [
            "BAO_TOKEN",
            "VAULT_TOKEN",
            "BAO_SKIP_VERIFY",
            "VAULT_SKIP_VERIFY",
            "BAO_NAMESPACE",
            "VAULT_NAMESPACE",
            "BAO_AGENT_ADDR",
            "VAULT_AGENT_ADDR",
            "BAO_CLIENT_CERT",
            "BAO_CLIENT_KEY",
            "VAULT_CLIENT_CERT",
            "VAULT_CLIENT_KEY",
        ] {
            login.env_remove(name);
        }
        if ca_pem.is_some() {
            login.arg(format!("-ca-cert={}", ca_file.display()));
        }
        let output = timeout(Duration::from_secs(180), login.output())
            .await
            .map_err(|_| Error::Timeout("OIDC browser callback".into()))?
            .map_err(|_| Error::Transport("cannot start OIDC browser login".into()))?;
        if !output.status.success() {
            return Err(Error::Forbidden(
                "OIDC helper did not validate the browser callback".into(),
            ));
        }
        let response: serde_json::Value = serde_json::from_slice(&output.stdout)
            .map_err(|_| Error::Transport("invalid OIDC helper response".into()))?;
        let auth = &response["auth"];
        let token = auth["client_token"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Transport("OIDC helper returned no token".into()))?;
        let accessor = auth["accessor"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Transport("OIDC helper returned no accessor".into()))?;
        let token = crate::SecretValue::new(token.as_bytes().to_vec());
        let accessor = crate::TokenAccessor(accessor.into());
        Ok(Self {
            directory,
            token,
            accessor,
            public_key,
        })
    }

    pub async fn connect(
        &self,
        config: &crate::Config,
        host: &str,
        principal: &str,
        certificate: &str,
    ) -> Result<std::process::ExitStatus> {
        verified_hosts(&config.management.known_hosts)?;
        if !matches!(principal, "ops" | "admin" | "root")
            || host.is_empty()
            || !host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
        {
            return Err(Error::InvalidConfig(
                "invalid SSH destination or principal".into(),
            ));
        }
        let certificate_path = self.directory.path().join("identity-cert.pub");
        std::fs::write(&certificate_path, certificate)
            .map_err(|_| Error::Transport("cannot stage SSH certificate".into()))?;
        Command::new("ssh")
            .args([
                "-F",
                "/dev/null",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "IdentityAgent=none",
            ])
            .arg("-o")
            .arg(format!(
                "UserKnownHostsFile={}",
                config.management.known_hosts.display()
            ))
            .arg("-o")
            .arg(format!("CertificateFile={}", certificate_path.display()))
            .arg("-i")
            .arg(self.directory.path().join("identity"))
            .arg("-l")
            .arg(principal)
            .arg("--")
            .arg(host)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .status()
            .await
            .map_err(|_| Error::Transport("cannot start certificate SSH session".into()))
    }
}

pub async fn identity_install_request(
    config: &ManagementConfig,
    address: IpAddr,
    host_alias: &str,
    idp: bool,
    input: &[u8],
) -> Result<()> {
    let command = if idp {
        "sudo -n /usr/local/libexec/xenkeep-idp"
    } else {
        "sudo -n /usr/local/libexec/xenkeep-obs"
    };
    let output = management_request(
        config,
        &address.to_string(),
        host_alias,
        command,
        &[input],
        RequestLimits {
            max_input: 4 * 1024 * 1024,
            max_output: 64 * 1024,
            deadline: Duration::from_secs(1800),
        },
    )
    .await?;
    helper_result(output)?;
    Ok(())
}

pub async fn identity_health_request(
    config: &ManagementConfig,
    address: IpAddr,
    host_alias: &str,
    idp: bool,
) -> Result<()> {
    let command = if idp {
        "systemctl is-active --quiet xenkeep-agent.service keycloak.service postgresql-xcp.service caddy.service"
    } else {
        "systemctl is-active --quiet xenkeep-agent.service grafana-server.service prometheus.service loki.service alloy.service node-exporter.service caddy.service"
    };
    let output = management_request(
        config,
        &address.to_string(),
        host_alias,
        command,
        &[],
        RequestLimits {
            max_input: 0,
            max_output: 4 * 1024,
            deadline: Duration::from_secs(20),
        },
    )
    .await?;
    if !output.status.success() {
        return Err(Error::Conflict(
            "required identity/observability/Agent service is not active".into(),
        ));
    }
    Ok(())
}
#[cfg(test)]
mod recovery_transport_tests {
    use super::*;
    #[test]
    fn host_key_pin_replaces_only_exact_host_aliases() {
        let directory = tempfile::tempdir().unwrap();
        let known_hosts = directory.path().join("known_hosts");
        let old = "node.example,node2.example ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA old\nnode.example.evil ssh-ed25519 BBBBBBBBBBBBBBBBBBBBBBBB kept\n";
        fs::write(&known_hosts, old).unwrap();
        pin_host_key(
            &known_hosts,
            "node.example",
            "ssh-ed25519 CCCCCCCCCCCCCCCCCCCCCCCC generated",
        )
        .unwrap();
        let result = fs::read_to_string(known_hosts).unwrap();
        assert!(result.contains("node.example.evil ssh-ed25519 BBBBBBBBBBBBBBBBBBBBBBBB kept"));
        assert!(!result.contains("node.example,node2.example"));
        assert!(result.contains("node.example ssh-ed25519 CCCCCCCCCCCCCCCCCCCCCCCC\n"));
    }

    #[test]
    fn host_key_cloud_init_preserves_key_and_disables_regeneration() {
        let cloud_init = crate::SecretValue::new(
            b"#cloud-config\n{\"ssh_deletekeys\":true,\"ssh_genkeytypes\":[\"rsa\"]}".to_vec(),
        );
        let key = HostKey {
            private: crate::SecretValue::new(b"private key\n".to_vec()),
            public: "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA host".into(),
        };
        let result = with_host_key(&cloud_init, &key).unwrap();
        let yaml = std::str::from_utf8(result.expose_at_transport_boundary()).unwrap();
        let value: serde_json::Value =
            serde_yaml::from_str(yaml.strip_prefix("#cloud-config\n").unwrap()).unwrap();
        assert_eq!(value["ssh_deletekeys"], false);
        assert!(value.get("ssh_genkeytypes").is_none());
        assert_eq!(value["ssh_keys"]["ed25519_private"], "private key\n");
        assert_eq!(
            value["ssh_keys"]["ed25519_public"],
            "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA host"
        );
    }

    #[test]
    fn restore_header_encodes_bounded_big_endian_lengths() {
        let header = postgres_restore_header(32, 4096, 512).expect("valid frame");
        assert_eq!(&header[..7], b"XCPPG1\0");
        assert_eq!(
            u64::from_be_bytes(header[7..15].try_into().expect("password length")),
            32
        );
        assert_eq!(
            u64::from_be_bytes(header[15..23].try_into().expect("globals length")),
            4096
        );
        assert_eq!(
            u64::from_be_bytes(header[23..31].try_into().expect("dump length")),
            512
        );
    }

    #[test]
    fn restore_header_rejects_invalid_component_sizes() {
        assert!(postgres_restore_header(31, 1, 1).is_err());
        assert!(postgres_restore_header(257, 1, 1).is_err());
        assert!(postgres_restore_header(32, 0, 1).is_err());
        assert!(postgres_restore_header(32, MAX_POSTGRES_GLOBALS + 1, 1).is_err());
        assert!(postgres_restore_header(32, 1, 0).is_err());
        assert!(postgres_restore_header(32, 1, MAX_POSTGRES_DUMP + 1).is_err());
    }
}
