use serde::Deserialize;
use serde_json::Value;
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::IpAddr,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub struct Incident {
    pub code: u8,
    pub message: String,
}
impl Incident {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}
impl std::fmt::Display for Incident {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Incident {}
fn failure() -> Incident {
    Incident::new(1, "deployment failed; inspect protected service state")
}
impl From<std::io::Error> for Incident {
    fn from(_: std::io::Error) -> Self {
        failure()
    }
}

pub struct RunOpts<'a> {
    pub data: Option<&'a [u8]>,
    pub timeout: Duration,
    pub user: Option<&'a str>,
    pub env: Option<&'a [(&'a str, &'a str)]>,
    pub cwd: Option<&'a Path>,
}
impl Default for RunOpts<'_> {
    fn default() -> Self {
        Self {
            data: None,
            timeout: Duration::from_secs(180),
            user: None,
            env: None,
            cwd: None,
        }
    }
}
pub fn run<I, S>(argv: I, opts: RunOpts<'_>) -> Result<(), Incident>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    execute(argv, opts, false).map(|_| ())
}
pub fn run_output<I, S>(argv: I, opts: RunOpts<'_>) -> Result<Output, Incident>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    execute(argv, opts, true)
}
fn execute<I, S>(argv: I, opts: RunOpts<'_>, capture: bool) -> Result<Output, Incident>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut args = argv.into_iter();
    let program = args.next().ok_or_else(failure)?;
    let mut command = if let Some(user) = opts.user {
        let mut c = Command::new("/usr/sbin/runuser");
        c.args(["-u", user, "--"]).arg(program);
        c
    } else {
        Command::new(program)
    };
    command.args(args).process_group(0).stderr(Stdio::null());
    // Anonymous files keep secret input off argv and avoid pipe backpressure.
    command.stdin(if let Some(data) = opts.data {
        use std::io::{Seek, SeekFrom};
        let mut input = tempfile::tempfile()?;
        input.write_all(data)?;
        input.seek(SeekFrom::Start(0))?;
        Stdio::from(input)
    } else {
        Stdio::null()
    });
    let mut output = if capture {
        Some(tempfile::tempfile()?)
    } else {
        None
    };
    command.stdout(match &output {
        Some(file) => Stdio::from(file.try_clone()?),
        None => Stdio::null(),
    });
    if let Some(env) = opts.env {
        command.env_clear().envs(env.iter().copied());
    }
    if let Some(cwd) = opts.cwd {
        command.current_dir(cwd);
    }
    let mut child = command
        .spawn()
        .map_err(|_| Incident::new(1, "deployment command could not start"))?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < opts.timeout => {
                thread::sleep(Duration::from_millis(20))
            }
            other => {
                let _ = Command::new("/usr/bin/kill")
                    .args(["-KILL", "--", &format!("-{}", child.id())])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = child.kill();
                let _ = child.wait();
                return Err(Incident::new(
                    1,
                    if other.is_err() {
                        "deployment command failed"
                    } else {
                        "deployment command deadline exceeded"
                    },
                ));
            }
        }
    };
    if !status.success() {
        return Err(Incident::new(1, "deployment command failed"));
    }
    let mut stdout = Vec::new();
    if let Some(file) = &mut output {
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut stdout)?;
    }
    Ok(Output {
        status,
        stdout,
        stderr: Vec::new(),
    })
}

pub fn trusted(path: impl AsRef<Path>, secret: bool) -> Result<PathBuf, Incident> {
    let path = path.as_ref();
    for item in path.ancestors() {
        let m = fs::symlink_metadata(item)?;
        if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(Incident::new(
                1,
                "deployment input must be root-owned and not writable by others",
            ));
        }
    }
    let m = fs::metadata(path)?;
    if !m.is_file() || (secret && m.mode() & 0o007 != 0) {
        return Err(Incident::new(
            1,
            "missing or unsafe service credential file",
        ));
    }
    Ok(path.to_path_buf())
}
fn passwd(name: &str) -> Result<Option<(u32, u32, String)>, Incident> {
    for line in fs::read_to_string("/etc/passwd")?.lines() {
        let fields: Vec<_> = line.split(':').collect();
        if fields.first() == Some(&name) {
            if fields.len() != 7 {
                return Err(failure());
            }
            return Ok(Some((
                fields[2].parse().map_err(|_| failure())?,
                fields[3].parse().map_err(|_| failure())?,
                fields[6].to_owned(),
            )));
        }
    }
    Ok(None)
}
pub fn uid(name: &str) -> Result<u32, Incident> {
    passwd(name)?.map(|r| r.0).ok_or_else(failure)
}
pub fn gid(name: &str) -> Result<u32, Incident> {
    for line in fs::read_to_string("/etc/group")?.lines() {
        let fields: Vec<_> = line.split(':').collect();
        if fields.first() == Some(&name) {
            return fields
                .get(2)
                .ok_or_else(failure)?
                .parse()
                .map_err(|_| failure());
        }
    }
    Err(failure())
}
pub fn atomic(
    path: impl AsRef<Path>,
    bytes: impl AsRef<[u8]>,
    mode: u32,
    user: &str,
) -> Result<(), Incident> {
    let path = path.as_ref();
    let parent = path.parent().ok_or_else(failure)?;
    let (uid, gid, _) = passwd(user)?.ok_or_else(failure)?;
    fs::create_dir_all(parent)?;
    for dir in parent.ancestors() {
        let m = fs::symlink_metadata(dir)?;
        if m.file_type().is_symlink() || ![0, uid].contains(&m.uid()) || m.mode() & 0o022 != 0 {
            return Err(Incident::new(1, "unsafe installation directory"));
        }
    }
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() || m.file_type().is_symlink() => {
            return Err(Incident::new(1, "unsafe installation target"));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(".xenkeep-")
        .tempfile_in(parent)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    std::os::unix::fs::chown(temporary.path(), Some(uid), Some(gid))?;
    temporary.write_all(bytes.as_ref())?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|_| failure())?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
pub fn account(name: &str) -> Result<(), Incident> {
    if let Some((uid, _, shell)) = passwd(name)? {
        if uid == 0 || !["/usr/sbin/nologin", "/bin/false"].contains(&shell.as_str()) {
            return Err(Incident::new(1, "existing service account is unsafe"));
        }
        Ok(())
    } else {
        run(
            [
                "/usr/sbin/useradd",
                "--system",
                "--home-dir",
                "/nonexistent",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                name,
            ],
            RunOpts::default(),
        )
    }
}
pub fn directory(path: impl AsRef<Path>, user: &str, mode: u32) -> Result<(), Incident> {
    let path = path.as_ref();
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(Incident::new(1, "unsafe service directory"));
    }
    fs::create_dir_all(path)?;
    let (uid, gid, _) = passwd(user)?.ok_or_else(failure)?;
    std::os::unix::fs::chown(path, Some(uid), Some(gid))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

// Deserialize recursively so duplicate fields cannot be hidden in nested objects.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON value without duplicate fields")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Unique, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((k, v)) = map.next_entry::<String, Unique>()? {
                    if values.insert(k, v.0).is_some() {
                        return Err(serde::de::Error::custom("duplicate installer field"));
                    }
                }
                Ok(Unique(Value::Object(values)))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(v) = seq.next_element::<Unique>()? {
                    values.push(v.0);
                }
                Ok(Unique(Value::Array(values)))
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Unique, E> {
                Ok(Unique(Value::from(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
        }
        d.deserialize_any(Visitor)
    }
}
pub fn parse_json_unique(raw: &[u8]) -> Result<Value, Incident> {
    serde_json::from_slice::<Unique>(raw)
        .map(|Unique(value)| value)
        .map_err(|_| Incident::new(1, "invalid or duplicate installer field"))
}
fn hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn network(value: &Value) -> Result<ipnet::IpNet, Incident> {
    let net: ipnet::IpNet = value
        .as_str()
        .ok_or_else(failure)?
        .parse()
        .map_err(|_| failure())?;
    if net.addr() != net.network() {
        return Err(Incident::new(1, "invalid management network"));
    }
    Ok(net)
}
pub fn request(kind: &str) -> Result<(Value, File), Incident> {
    if !rustix::process::geteuid().is_root()
        || std::env::args_os().count() != 2
        || !["idp", "obs"].contains(&kind)
    {
        return Err(Incident::new(
            1,
            "installer requires root and structured stdin, without arguments",
        ));
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let mut raw = Vec::new();
    std::io::stdin().take(65537).read_to_end(&mut raw)?;
    if raw.len() > 65536 {
        return Err(Incident::new(1, "installer request too large"));
    }
    let mut value = parse_json_unique(&raw)?;
    let object = value
        .as_object()
        .ok_or_else(|| Incident::new(1, "installer request must be an object"))?;
    let mut keys = vec!["host", "address", "management_cidr"];
    keys.extend(if kind == "idp" {
        vec!["operation", "login_cidrs", "access_config"]
    } else {
        vec!["keycloak_host", "realm", "groups"]
    });
    if kind == "idp" && value["operation"] == "complete-bootstrap" {
        keys.extend([
            "replacement_verified",
            "break_glass_verified",
            "recovery_custody_verified",
        ]);
    }
    if object.len() != keys.len() || keys.iter().any(|k| !object.contains_key(*k)) {
        return Err(Incident::new(1, "unexpected or missing installer fields"));
    }
    for key in if kind == "obs" {
        &["host", "keycloak_host", "realm"][..]
    } else {
        &["host"][..]
    } {
        if !value[*key].as_str().is_some_and(hostname) {
            return Err(Incident::new(1, "invalid host or realm"));
        }
    }
    let address: IpAddr = value["address"]
        .as_str()
        .ok_or_else(failure)?
        .parse()
        .map_err(|_| failure())?;
    let net = network(&value["management_cidr"])?;
    if !net.contains(&address)
        || net.prefix_len() == 0
        || address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
    {
        return Err(Incident::new(1, "invalid management network"));
    }
    if kind == "idp" {
        if !value["access_config"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty() && s.len() <= 65536 && !s.contains('\0'))
        {
            return Err(Incident::new(
                1,
                "invalid server-side reconciliation configuration",
            ));
        }
        if !matches!(
            value["operation"].as_str(),
            Some("install" | "complete-bootstrap")
        ) {
            return Err(Incident::new(
                1,
                "invalid identity operation or login networks",
            ));
        }
        let cidrs = value["login_cidrs"].as_array_mut().ok_or_else(failure)?;
        if cidrs.is_empty() {
            return Err(Incident::new(
                1,
                "invalid identity operation or login networks",
            ));
        }
        for cidr in cidrs {
            *cidr = network(cidr)?.to_string().into();
        }
    } else {
        let groups = value["groups"].as_object().ok_or_else(failure)?;
        let mut seen = std::collections::HashSet::new();
        if groups.len() != 3
            || ["admin", "operator", "viewer"]
                .iter()
                .any(|k| !groups.contains_key(*k))
            || groups.values().any(|v| {
                !v.as_str().is_some_and(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        && seen.insert(s)
                })
            })
        {
            return Err(Incident::new(1, "invalid Grafana group mapping"));
        }
    }
    for source in fs::read_dir("/usr/local/libexec")? {
        let source = source?;
        if source.file_type()?.is_file() {
            trusted(source.path(), false)?;
        }
    }
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(format!("/run/xenkeep-{kind}-install.lock"))?;
    lock.try_lock()
        .map_err(|_| Incident::new(1, "installer already running"))?;
    Ok((value, lock))
}
pub fn ip_literal(value: &str) -> Result<String, Incident> {
    match value
        .parse::<IpAddr>()
        .map_err(|_| Incident::new(1, "invalid IP address"))?
    {
        IpAddr::V4(a) => Ok(a.to_string()),
        IpAddr::V6(a) => Ok(format!("[{a}]")),
    }
}
pub fn unit(name: &str) -> Result<(), Incident> {
    if name.contains('/') || name == ".." {
        return Err(failure());
    }
    atomic(
        Path::new("/etc/systemd/system").join(name),
        fs::read(trusted(Path::new("/usr/local/libexec").join(name), false)?)?,
        0o644,
        "root",
    )
}
pub fn enable(names: &[&str]) -> Result<(), Incident> {
    run(["/usr/bin/systemctl", "daemon-reload"], RunOpts::default())?;
    for name in names {
        for action in ["enable", "restart"] {
            run(["/usr/bin/systemctl", action, name], RunOpts::default())?;
        }
        run(
            ["/usr/bin/systemctl", "is-active", "--quiet", name],
            RunOpts::default(),
        )?;
    }
    Ok(())
}
pub fn tls() -> Result<(), Incident> {
    for name in ["server.crt", "server.key", "ca.crt"] {
        trusted(
            Path::new("/etc/xenkeep/tls").join(name),
            name == "server.key",
        )?;
    }
    Ok(())
}
pub fn ready(url: &str, extra: &[&str]) -> Result<(), Incident> {
    let start = Instant::now();
    loop {
        let args = ["/usr/bin/curl", "--fail", "--silent", "--max-time", "5"]
            .into_iter()
            .chain(extra.iter().copied())
            .chain([url]);
        if run(
            args,
            RunOpts {
                timeout: Duration::from_secs(10),
                ..Default::default()
            },
        )
        .is_ok()
        {
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(120) {
            return Err(Incident::new(1, "service readiness deadline exceeded"));
        }
        thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicate_nested_request_fields() {
        assert!(
            serde_json::from_str::<Unique>(r#"{"groups":{"admin":"one","admin":"two"}}"#).is_err()
        );
        assert!(parse_json_unique(br#"{"groups":{"admin":"one","admin":"two"}}"#).is_err());
    }
    #[test]
    fn validates_host_labels_and_strict_networks() {
        assert!(hostname("idp.lab.internal"));
        assert!(!hostname("-idp.lab.internal"));
        assert!(!hostname("Idp.lab.internal"));
        assert!(network(&Value::from("10.0.0.1/24")).is_err());
        assert!(network(&Value::from("10.0.0.0/24")).is_ok());
    }
}
