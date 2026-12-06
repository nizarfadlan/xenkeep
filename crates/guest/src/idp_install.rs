use crate::artifact::{install_tree, pins};
use crate::common::{self, Incident, RunOpts};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn run() -> u8 {
    match dispatch() {
        Ok(()) => 0,
        Err(incident) => {
            eprintln!("{}", incident.message);
            incident.code
        }
    }
}

pub(super) fn io_error(_: io::Error) -> Incident {
    Incident::new(1, "deployment filesystem operation failed")
}

pub(super) fn remove_missing(path: impl AsRef<Path>) -> Result<(), Incident> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(error)),
    }
}

pub(super) fn switch_link(
    name: &str,
    target: &Path,
    message: &'static str,
) -> Result<(), Incident> {
    let link = Path::new("/opt/xenkeep").join(name);
    match fs::symlink_metadata(&link) {
        Ok(metadata) if !metadata.is_symlink() => return Err(Incident::new(1, message)),
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(io_error(error)),
    }
    let temporary = Path::new("/opt/xenkeep").join(format!(".{name}-current"));
    remove_missing(&temporary)?;
    let filename = target
        .file_name()
        .ok_or_else(|| Incident::new(1, "invalid component installation"))?;
    symlink(filename, &temporary).map_err(io_error)?;
    fs::rename(temporary, link).map_err(io_error)
}

pub(super) fn prerequisites(commands: &[&str], message: &'static str) -> Result<(), Incident> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for command in commands {
        if !std::env::split_paths(&path).any(|directory| {
            fs::metadata(directory.join(command)).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        }) {
            return Err(Incident::new(1, format!("{message}: {command}")));
        }
    }
    Ok(())
}

fn template_blocks(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut start = None;
    let mut offset = 0;
    text.split_inclusive('\n').filter_map(move |line| {
        let end = offset + line.len();
        let exact = line.strip_suffix('\n').unwrap_or(line);
        if start.is_none() && exact == "template {" {
            start = Some(offset);
        }
        offset = end;
        if exact == "}" {
            start.take().map(|begin| (begin, end))
        } else {
            None
        }
    })
}

fn strip_bootstrap_template(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut cursor = 0;
    for (start, end) in template_blocks(text) {
        let block = &text[start..end];
        if block.contains("destination = \"/var/lib/xenkeep/rendered/keycloak-bootstrap.json\"")
            || block.contains("keycloak/admin")
        {
            result.push_str(&text[cursor..start]);
            cursor = end;
        }
    }
    result.push_str(&text[cursor..]);
    result
}

fn complete_bootstrap(value: &serde_json::Value) -> Result<(), Incident> {
    if ![
        "replacement_verified",
        "break_glass_verified",
        "recovery_custody_verified",
    ]
    .iter()
    .all(|name| value[name].as_bool() == Some(true))
    {
        return Err(Incident::new(
            1,
            "bootstrap removal requires verified replacement and recovery custody",
        ));
    }
    common::atomic(
        "/etc/keycloak/.bootstrap-complete",
        b"verified\n",
        0o600,
        "root",
    )?;
    let bootstrap = Path::new("/etc/keycloak/bootstrap.env");
    if bootstrap.exists() {
        remove_missing(common::trusted(bootstrap, true)?)?;
    }
    remove_missing("/var/lib/xenkeep/rendered/keycloak-bootstrap.json")?;
    let agent = Path::new("/etc/xenkeep/agent.hcl");
    if agent.exists() {
        let contents = fs::read_to_string(agent).map_err(io_error)?;
        for (start, end) in template_blocks(&contents) {
            let block = &contents[start..end];
            if block.contains("keycloak/admin") {
                for line in block.lines() {
                    if let Some(path) = line
                        .trim_start()
                        .strip_prefix("destination = \"")
                        .and_then(|line| line.split('\"').next())
                        .filter(|path| {
                            path.strip_prefix("/var/lib/xenkeep/rendered/secret-")
                                .and_then(|path| path.strip_suffix(".json"))
                                .is_some_and(|number| {
                                    !number.is_empty()
                                        && number.bytes().all(|byte| byte.is_ascii_digit())
                                })
                        })
                    {
                        remove_missing(path)?;
                        break;
                    }
                }
            }
        }
        let stripped = strip_bootstrap_template(&contents);
        if stripped != contents {
            common::atomic(agent, stripped.as_bytes(), 0o600, "root")?;
        }
    }
    common::run(
        ["/usr/bin/systemctl", "restart", "xenkeep-agent.service"],
        RunOpts::default(),
    )?;
    common::enable(&["keycloak.service"])
}

fn pg_initialize() -> Result<(), Incident> {
    let data = Path::new("/var/lib/postgresql/data");
    if !data.join("PG_VERSION").exists() {
        if data.exists()
            && fs::read_dir(data)
                .map_err(io_error)?
                .next()
                .transpose()
                .map_err(io_error)?
                .is_some()
        {
            return Err(Incident::new(
                1,
                "refusing to initialize nonempty PostgreSQL directory",
            ));
        }
        common::directory(data, "postgres", 0o700)?;
        common::run(
            [
                "/opt/xenkeep/postgresql/bin/initdb",
                "-D",
                "/var/lib/postgresql/data",
                "--auth-local=peer",
                "--auth-host=scram-sha-256",
                "--encoding=UTF8",
            ],
            RunOpts {
                user: Some("postgres"),
                ..RunOpts::default()
            },
        )?;
    }
    if fs::read_to_string(data.join("PG_VERSION"))
        .map_err(io_error)?
        .trim()
        != "18"
    {
        return Err(Incident::new(1, "incompatible PostgreSQL data version"));
    }
    common::atomic(data.join("postgresql.auto.conf"), b"listen_addresses = '127.0.0.1'\nport = 5432\npassword_encryption = 'scram-sha-256'\nunix_socket_directories = '/run/postgresql-xcp'\n", 0o600, "postgres")?;
    common::atomic(
        data.join("pg_hba.conf"),
        b"local all postgres peer\nhost keycloak keycloak 127.0.0.1/32 scram-sha-256\n",
        0o600,
        "postgres",
    )
}

fn pg_ensure_database() -> Result<(), Incident> {
    let contents = fs::read_to_string(common::trusted("/etc/keycloak/database.env", true)?)
        .map_err(io_error)?;
    let mut passwords = contents
        .lines()
        .filter_map(|line| line.strip_prefix("KC_DB_PASSWORD="));
    let password = passwords
        .next()
        .filter(|password| {
            (32..=256).contains(&password.len())
                && password
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        .ok_or_else(|| {
            Incident::new(
                1,
                "Agent database password must be a 32-256 character URL-safe secret",
            )
        })?;
    if passwords.next().is_some() {
        return Err(Incident::new(
            1,
            "Agent database password must be a 32-256 character URL-safe secret",
        ));
    }
    // Existing roles keep their password; only explicit rotation changes credentials.
    let sql = format!(
        "SELECT 'CREATE ROLE keycloak LOGIN PASSWORD ''{password}''' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='keycloak')\\gexec\nSELECT 'CREATE DATABASE keycloak OWNER keycloak' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='keycloak')\\gexec\n"
    );
    common::run(
        [
            "/opt/xenkeep/postgresql/bin/psql",
            "-h",
            "/run/postgresql-xcp",
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
        ],
        RunOpts {
            data: Some(sql.as_bytes()),
            user: Some("postgres"),
            ..RunOpts::default()
        },
    )?;
    common::run(
        [
            "/opt/xenkeep/postgresql/bin/psql",
            "-h",
            "127.0.0.1",
            "-U",
            "keycloak",
            "-d",
            "keycloak",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "SELECT 1",
        ],
        RunOpts {
            env: Some(&[("PGPASSWORD", password)]),
            ..RunOpts::default()
        },
    )
}

pub fn dispatch() -> Result<(), Incident> {
    let (value, _lock) = common::request("idp")?;
    if value["operation"] == "complete-bootstrap" {
        return complete_bootstrap(&value);
    }
    let selected = pins(&["keycloak", "postgresql", "caddy", "java21"])?;
    if selected["keycloak"].version != "26.8.2"
        || selected["postgresql"].version != "18.7"
        || !selected["java21"].version.starts_with("21.")
    {
        return Err(Incident::new(1, "unsupported identity component version"));
    }
    prerequisites(
        &[
            "make",
            "gcc",
            "pkg-config",
            "openssl",
            "runuser",
            "curl",
            "systemctl",
        ],
        "missing preinstalled build/runtime prerequisite",
    )?;
    common::run(
        [
            "/usr/bin/pkg-config",
            "--exists",
            "openssl",
            "readline",
            "zlib",
        ],
        RunOpts::default(),
    )?;
    common::tls()?;
    common::trusted("/etc/keycloak/database.env", true)?;
    if !Path::new("/etc/keycloak/.bootstrap-complete").exists() {
        common::trusted("/etc/keycloak/bootstrap.env", true)?;
    }
    let text = |name: &str| {
        value[name]
            .as_str()
            .ok_or_else(|| Incident::new(1, "invalid identity installer field"))
    };
    common::atomic(
        "/etc/xenkeep/access.yaml",
        text("access_config")?.as_bytes(),
        0o600,
        "root",
    )?;
    common::trusted("/etc/xenkeep/access.yaml", true)?;
    common::trusted("/usr/local/bin/xenkeep", false)?;
    for name in ["postgres", "keycloak", "caddy"] {
        common::account(name)?;
    }
    for (path, user) in [
        ("/var/lib/postgresql", "postgres"),
        ("/var/lib/keycloak", "keycloak"),
        ("/var/lib/caddy", "caddy"),
    ] {
        common::directory(path, user, 0o700)?;
    }
    let stage = tempfile::Builder::new()
        .prefix("xenkeep-idp-")
        .tempdir_in("/run")
        .map_err(io_error)?;
    let mut paths: HashMap<String, PathBuf> = HashMap::new();
    for (name, pin) in &selected {
        if name != "postgresql" {
            paths.insert(name.clone(), install_tree(name, pin, stage.path())?);
        }
    }
    let pg_pin = &selected["postgresql"];
    let pg = Path::new("/opt/xenkeep").join(format!("postgresql-{}", pg_pin.version));
    let source = install_tree("postgresql-source", pg_pin, stage.path())?;
    if !pg.exists() {
        let build = stage.path().join("pg-build");
        common::run(
            [Path::new("/usr/bin/cp"), Path::new("-a"), &source, &build],
            RunOpts::default(),
        )?;
        let configure = build.join("configure");
        let prefix = format!("--prefix={}", pg.display());
        common::run(
            [
                configure.as_os_str(),
                prefix.as_ref(),
                "--with-ssl=openssl".as_ref(),
                "--without-icu".as_ref(),
            ],
            RunOpts {
                timeout: Duration::from_secs(300),
                cwd: Some(&build),
                ..RunOpts::default()
            },
        )?;
        common::run(
            [
                Path::new("/usr/bin/make"),
                Path::new("-C"),
                &build,
                Path::new("-j2"),
            ],
            RunOpts {
                timeout: Duration::from_secs(900),
                ..RunOpts::default()
            },
        )?;
        common::run(
            [
                Path::new("/usr/bin/make"),
                Path::new("-C"),
                &build,
                Path::new("install"),
            ],
            RunOpts::default(),
        )?;
        common::atomic(
            pg.join(".artifact-sha256"),
            pg_pin.sha256.as_bytes(),
            0o644,
            "root",
        )?;
    } else if pg.is_symlink()
        || fs::read_to_string(pg.join(".artifact-sha256")).map_err(io_error)? != pg_pin.sha256
    {
        return Err(Incident::new(
            1,
            "PostgreSQL installation has conflicting provenance",
        ));
    }
    paths.insert("postgresql".into(), pg);
    for (name, path) in &paths {
        switch_link(name, path, "conflicting component installation")?;
    }
    let keycloak_data = paths["keycloak"].join("data");
    if keycloak_data.is_dir() && !keycloak_data.is_symlink() {
        if fs::read_dir(&keycloak_data)
            .map_err(io_error)?
            .next()
            .transpose()
            .map_err(io_error)?
            .is_some()
        {
            return Err(Incident::new(
                1,
                "Keycloak archive contains unexpected runtime state",
            ));
        }
        fs::remove_dir(&keycloak_data).map_err(io_error)?;
    }
    if !keycloak_data.exists() {
        symlink("/var/lib/keycloak", keycloak_data).map_err(io_error)?;
    }
    let java = paths["java21"]
        .to_str()
        .ok_or_else(|| Incident::new(1, "invalid Java installation"))?;
    common::run(
        [
            paths["keycloak"].join("bin/kc.sh").as_os_str(),
            "build".as_ref(),
            "--db=postgres".as_ref(),
            "--health-enabled=true".as_ref(),
            "--metrics-enabled=true".as_ref(),
        ],
        RunOpts {
            env: Some(&[
                ("PATH", "/usr/bin:/bin"),
                ("JAVA_HOME", java),
                ("HOME", "/var/lib/keycloak"),
            ]),
            ..RunOpts::default()
        },
    )?;
    let host = text("host")?;
    common::atomic("/etc/keycloak/keycloak.conf", format!("db=postgres\ndb-url=jdbc:postgresql://127.0.0.1:5432/keycloak\ndb-username=keycloak\nhostname=https://{host}\nhttp-enabled=true\nhttp-host=127.0.0.1\nhttp-port=8080\nproxy-headers=xforwarded\nproxy-trusted-addresses=127.0.0.1,::1\nhttp-management-host=127.0.0.1\nhealth-enabled=true\nmetrics-enabled=true\n").as_bytes(), 0o644, "root")?;
    remove_missing("/usr/local/libexec/access-reconcile.py")?;
    let login = value["login_cidrs"]
        .as_array()
        .ok_or_else(|| Incident::new(1, "invalid login networks"))?
        .iter()
        .map(|cidr| {
            cidr.as_str()
                .ok_or_else(|| Incident::new(1, "invalid login networks"))
        })
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    let address = common::ip_literal(text("address")?)?;
    let proxy = fs::read_to_string(common::trusted("/usr/local/libexec/proxy.conf", false)?)
        .map_err(io_error)?
        .replace("@HOST@", host)
        .replace("@ADDRESS@", &address)
        .replace("@MANAGEMENT@", text("management_cidr")?)
        .replace("@LOGIN@", &login);
    common::atomic("/etc/caddy/Caddyfile", proxy.as_bytes(), 0o644, "root")?;
    for filename in ["server.crt", "server.key", "ca.crt"] {
        let bytes = fs::read(Path::new("/etc/xenkeep/tls").join(filename)).map_err(io_error)?;
        common::atomic(
            Path::new("/etc/caddy/tls").join(filename),
            &bytes,
            0o600,
            "caddy",
        )?;
    }
    for name in [
        "postgresql-xcp.service",
        "keycloak.service",
        "caddy.service",
        "access-reconcile.service",
        "access-reconcile.timer",
    ] {
        common::unit(name)?;
    }
    pg_initialize()?;
    common::enable(&["postgresql-xcp.service"])?;
    pg_ensure_database()?;
    common::enable(&[
        "keycloak.service",
        "caddy.service",
        "access-reconcile.timer",
    ])?;
    common::ready("http://127.0.0.1:9000/health/ready", &[])?;
    let resolve = format!("{host}:443:{address}");
    common::ready(
        &format!("https://{host}/realms/master/.well-known/openid-configuration"),
        &["--cacert", "/etc/xenkeep/tls/ca.crt", "--resolve", &resolve],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idp_bootstrap_completion_strips_bootstrap_templates_and_preserves_others() {
        let other = "template {\n  contents = \"keep\"\n  destination = \"/etc/keycloak/database.env\"\n  exec {\n    command = [\"reload\"]\n  }\n}\n";
        let generic = "template {\n  contents = \"{{ with secret 'custom-kv/data/tenant/keycloak/admin' }}\"\n  destination = \"/var/lib/xenkeep/rendered/secret-0.json\"\n  exec {\n    command = [\"reload\"]\n  }\n}\n";
        let bootstrap = "template {\n  contents = \"remove\"\n  destination = \"/var/lib/xenkeep/rendered/keycloak-bootstrap.json\"\n  exec {\n    command = [\"reload\"]\n  }\n}\n";
        let result = strip_bootstrap_template(&format!("{other}{generic}{bootstrap}{other}"));
        assert_eq!(result, format!("{other}{other}"));
        assert_eq!(strip_bootstrap_template(&result), result);
    }

    #[test]
    fn incomplete_and_indented_blocks_are_preserved() {
        let text = " template {\nkeycloak/admin\n}\ntemplate {\nkeycloak/admin\n";
        assert_eq!(strip_bootstrap_template(text), text);
    }
}
