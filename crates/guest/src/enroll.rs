use crate::artifact::{self, Pin};
use crate::common::{self, Incident, RunOpts};
use reqwest::blocking::Client;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BASE: &str = "/var/lib/xenkeep";
const MAX_BODY: u64 = 1024 * 1024;
const FAILED: &str =
    "guest identity operation failed; inspect custody, trust, permissions and enrollment state";

fn fail(message: &'static str) -> Incident {
    Incident::new(1, message)
}

fn io_error(_: std::io::Error) -> Incident {
    fail(FAILED)
}

fn read_json(path: &Path) -> Result<Value, Incident> {
    serde_json::from_slice(&fs::read(path).map_err(io_error)?).map_err(|_| fail(FAILED))
}

fn nonempty(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|value| !value.is_empty() && !value.contains(['\r', '\n', '\0']))
}

fn text(value: &Value) -> Result<&str, Incident> {
    value.as_str().ok_or_else(|| fail(FAILED))
}

fn config_text<'a>(cfg: &'a Value, key: &str) -> Result<&'a str, Incident> {
    text(&cfg[key])
}

pub trait Backend {
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        token: Option<&str>,
    ) -> Result<Value, Incident>;
}

impl<F> Backend for F
where
    F: Fn(&str, &str, Option<&Value>, Option<&str>) -> Result<Value, Incident>,
{
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        token: Option<&str>,
    ) -> Result<Value, Incident> {
        self(method, path, body, token)
    }
}

struct HttpBackend {
    client: std::cell::OnceCell<Result<Client, Incident>>,
    address: String,
}

pub fn backend_client() -> Result<Client, Incident> {
    let pem = fs::read("/etc/xenkeep/backend-ca.pem").map_err(io_error)?;
    let ca = reqwest::Certificate::from_pem(&pem).map_err(|_| fail(FAILED))?;
    Client::builder()
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| fail("backend request failed; do not replay an ambiguous unwrap"))
}

impl Backend for HttpBackend {
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        token: Option<&str>,
    ) -> Result<Value, Incident> {
        let url = format!("{}/v1/{path}", self.address.trim_end_matches('/'));
        let url = reqwest::Url::parse(&url).map_err(|_| fail(FAILED))?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(fail(
                "backend request failed; do not replay an ambiguous unwrap",
            ));
        }
        let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| fail(FAILED))?;
        let client = self
            .client
            .get_or_init(backend_client)
            .as_ref()
            .map_err(|error| Incident::new(error.code, error.message.clone()))?;
        let mut request = client
            .request(method, url)
            .header("Content-Type", "application/json");
        if let Some(token) = token {
            request = request.header("X-Vault-Token", token);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .map_err(|_| fail("backend request failed; do not replay an ambiguous unwrap"))?;
        if response.status().is_redirection() {
            return Err(fail("backend redirect refused"));
        }
        if !response.status().is_success() {
            return Err(fail(match response.status().as_u16() {
                403 => "backend authorization denied; inspect enrollment custody",
                503 => "backend sealed or unavailable; retain guest credentials",
                _ => "backend request rejected",
            }));
        }
        let mut raw = Vec::new();
        response
            .take(MAX_BODY + 1)
            .read_to_end(&mut raw)
            .map_err(|_| fail("backend request failed; do not replay an ambiguous unwrap"))?;
        if raw.len() as u64 > MAX_BODY {
            return Err(fail("backend response exceeded size limit"));
        }
        if raw.is_empty() {
            return Ok(json!({}));
        }
        serde_json::from_slice(&raw)
            .map_err(|_| fail("backend request failed; do not replay an ambiguous unwrap"))
    }
}

fn get(backend: &impl Backend, path: &str, token: &str) -> Result<Value, Incident> {
    backend.request("GET", path, None, Some(token))
}

fn post(
    backend: &impl Backend,
    path: &str,
    token: Option<&str>,
    body: &Value,
) -> Result<Value, Incident> {
    backend.request("POST", path, Some(body), token)
}

// Parse ISO-8601 timestamps emitted by the wrapping API, including fractional seconds and offsets.
fn creation_time(value: &str) -> Option<f64> {
    let (date, time) = value.split_once(['T', ' '])?;
    let mut date = date.split('-');
    let year: i64 = date.next()?.parse().ok()?;
    let month: i64 = date.next()?.parse().ok()?;
    let day: i64 = date.next()?.parse().ok()?;
    if date.next().is_some() || !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=days).contains(&day) {
        return None;
    }
    let (time, offset) = if let Some(time) = time.strip_suffix('Z') {
        (time, 0_i64)
    } else {
        let index = time.find(['+', '-'])?;
        let (time, zone) = time.split_at(index);
        let mut parts = zone[1..].split(':');
        let hour: i64 = parts.next()?.parse().ok()?;
        let minute: i64 = parts.next()?.parse().ok()?;
        if parts.next().is_some() || !(0..=23).contains(&hour) || !(0..=59).contains(&minute) {
            return None;
        }
        (
            time,
            (hour * 3600 + minute * 60) * if zone.starts_with('-') { -1 } else { 1 },
        )
    };
    let mut parts = time.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next()?.parse().ok()?;
    let seconds = parts.next()?;
    if !seconds
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    let second: f64 = seconds.parse().ok()?;
    if parts.next().is_some() || hour > 23 || minute > 59 || !(0.0..60.0).contains(&second) {
        return None;
    }
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let month = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some((days * 86400 + i64::from(hour) * 3600 + i64::from(minute) * 60 - offset) as f64 + second)
}

fn validate_lookup(data: &Value, expected: &str, now: f64) -> Result<(), Incident> {
    if data["creation_path"].as_str() != Some(expected) {
        return Err(fail(
            "wrapping creation path mismatch; request new enrollment",
        ));
    }
    let ttl = data["creation_ttl"]
        .as_f64()
        .filter(|ttl| *ttl > 0.0 && *ttl <= 600.0)
        .ok_or_else(|| fail("wrapping TTL invalid; request new enrollment"))?;
    let created = data["creation_time"]
        .as_str()
        .and_then(creation_time)
        .ok_or_else(|| fail("wrapping creation time invalid; request new enrollment"))?;
    let age = now - created;
    if age < -30.0 || age >= ttl {
        return Err(fail("wrapping token expired; request new enrollment"));
    }
    Ok(())
}

fn now() -> Result<f64, Incident> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| fail(FAILED))?
        .as_secs_f64())
}

fn validate_secret(data: &Value) -> Result<(), Incident> {
    if !nonempty(&data["secret_id"]) || !nonempty(&data["secret_id_accessor"]) {
        return Err(fail(
            "unwrap returned no machine credential; request new enrollment",
        ));
    }
    if ["secret_id_num_uses", "secret_id_ttl"]
        .iter()
        .any(|key| data[*key].as_u64() != Some(0))
    {
        return Err(fail(
            "machine SecretID is not reusable; request corrected enrollment",
        ));
    }
    Ok(())
}

fn machine_role(cfg: &Value) -> Result<&str, Incident> {
    let parts: Vec<_> = config_text(cfg, "wrapping_creation_path")?
        .split('/')
        .collect();
    if parts.len() != 5 || parts[..3] != ["auth", "approle", "role"] || parts[4] != "secret-id" {
        return Err(fail("machine role path invalid"));
    }
    if !parts[3].strip_prefix("vm-").is_some_and(|marker| {
        marker.len() == 64
            && marker
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }) {
        return Err(fail("machine role identity invalid"));
    }
    Ok(parts[3])
}

fn machine_token(backend: &impl Backend, token: &str, role: &str) -> Result<String, Incident> {
    let response = get(backend, "auth/token/lookup-self", token)?;
    let own = &response["data"];
    if own["meta"]["role_name"].as_str() != Some(role)
        || !own["policies"]
            .as_array()
            .is_some_and(|policies| policies.iter().any(|policy| policy.as_str() == Some(role)))
    {
        return Err(fail("machine token identity mismatch"));
    }
    if !nonempty(&own["accessor"]) {
        return Err(fail("machine token accessor unavailable"));
    }
    Ok(text(&own["accessor"])?.to_owned())
}

fn sync_directory(path: &Path) -> Result<(), Incident> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(io_error)
}

// Enrollment's durable state belongs to the invoking uid, also allowing isolated non-root tests.
fn secret_atomic(path: &Path, bytes: &[u8]) -> Result<(), Incident> {
    let parent = path.parent().ok_or_else(|| fail(FAILED))?;
    let mut file = tempfile::Builder::new()
        .prefix(".enroll-")
        .tempfile_in(parent)
        .map_err(io_error)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(io_error)?;
    file.write_all(bytes).map_err(io_error)?;
    file.as_file().sync_all().map_err(io_error)?;
    file.persist(path).map_err(|_| fail(FAILED))?;
    sync_directory(parent)
}

fn json_atomic(path: &Path, data: &Value) -> Result<(), Incident> {
    secret_atomic(path, &serde_json::to_vec(data).map_err(|_| fail(FAILED))?)
}

fn marker(base: &Path, path: &Path, message: &[u8], already: &'static str) -> Result<(), Incident> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                fail(already)
            } else {
                io_error(error)
            }
        })?;
    file.write_all(message)
        .and_then(|()| file.sync_all())
        .map_err(io_error)?;
    sync_directory(base)
}

fn enroll(cfg: &Value, base: &Path, backend: &impl Backend) -> Result<(), Incident> {
    let secret = base.join("secret-id");
    if secret.exists() {
        if base.join("wrapping-token").exists() {
            return Err(fail(
                "existing identity requires explicit verified rotation, not bootstrap overwrite",
            ));
        }
        let metadata = fs::symlink_metadata(&secret).map_err(io_error)?;
        if metadata.file_type().is_symlink()
            || metadata.mode() & 0o777 != 0o600
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || !nonempty(&Value::String(
                fs::read_to_string(&secret).map_err(io_error)?,
            ))
        {
            return Err(fail("durable SecretID permissions invalid"));
        }
        return Ok(());
    }
    let attempted = base.join("unwrap-attempted");
    if attempted.exists() {
        return Err(fail(
            "unwrap was already attempted; issue a replacement enrollment after investigation",
        ));
    }
    let wrapper = fs::read_to_string(base.join("wrapping-token")).map_err(io_error)?;
    let wrapper = wrapper.trim();
    if !nonempty(&Value::String(wrapper.to_owned())) {
        return Err(fail("wrapping token missing; request new enrollment"));
    }
    let lookup = post(backend, "sys/wrapping/lookup", Some(wrapper), &json!({}))?;
    validate_lookup(
        &lookup["data"],
        config_text(cfg, "wrapping_creation_path")?,
        now()?,
    )?;
    marker(
        base,
        &attempted,
        b"Unwrap attempted; do not reuse wrapping credential.\n",
        "unwrap was already attempted; issue a replacement enrollment after investigation",
    )?;
    fs::remove_file(base.join("wrapping-token")).map_err(io_error)?;
    let response = post(backend, "sys/wrapping/unwrap", Some(wrapper), &json!({}))?;
    let data = &response["data"];
    validate_secret(data)?;
    secret_atomic(
        &base.join("secret-id-accessor"),
        text(&data["secret_id_accessor"])?.as_bytes(),
    )?;
    secret_atomic(&secret, text(&data["secret_id"])?.as_bytes())
}

fn clear_rotation_stage(base: &Path) -> Result<(), Incident> {
    let stage = base.join("rotation-secret.json");
    match fs::symlink_metadata(&stage) {
        Ok(metadata) => {
            if !metadata.is_file() {
                return Err(fail("staged machine credential is not a regular file"));
            }
            fs::remove_file(stage).map_err(io_error)?;
            sync_directory(base)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(error)),
    }
}

struct Rotation {
    token: String,
    accessor: String,
    updates: Option<Map<String, Value>>,
}

fn rotate_secret_id(
    cfg: &Value,
    base: &Path,
    backend: &impl Backend,
    token: String,
    fields: &Map<String, Value>,
    old_accessor: String,
) -> Result<Rotation, Incident> {
    let Some(request) = fields
        .get("rotation_request")
        .filter(|value| nonempty(value))
    else {
        return Ok(Rotation {
            token,
            accessor: old_accessor,
            updates: None,
        });
    };
    let request_id = text(request)?;
    if fields.get("rotation_ack") == Some(request) {
        clear_rotation_stage(base)?;
        return Ok(Rotation {
            token,
            accessor: old_accessor,
            updates: None,
        });
    }
    if request_id.len() != 32
        || !request_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !matches!(
            fields.get("rotation_phase").and_then(Value::as_str),
            Some("pending" | "staged")
        )
    {
        return Err(fail("machine credential rotation request invalid"));
    }
    let role = machine_role(cfg)?;
    let stage = base.join("rotation-secret.json");
    let data = match fs::symlink_metadata(&stage) {
        Ok(metadata) => {
            if !metadata.is_file() {
                return Err(fail("staged machine credential is not a regular file"));
            }
            read_json(&stage)?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let wrapper = fields
                .get("rotation_wrapper_token")
                .filter(|value| nonempty(value))
                .and_then(Value::as_str)
                .ok_or_else(|| fail("rotation wrapper missing; retain the existing credential"))?;
            let lookup = post(backend, "sys/wrapping/lookup", Some(wrapper), &json!({}))?;
            validate_lookup(
                &lookup["data"],
                config_text(cfg, "wrapping_creation_path")?,
                now()?,
            )?;
            marker(
                base,
                &base.join(format!("rotation-{request_id}-attempted")),
                b"Unwrap attempted; do not reuse this wrapper.\n",
                "rotation unwrap was already attempted; retain the old credential and investigate",
            )?;
            let response = post(backend, "sys/wrapping/unwrap", Some(wrapper), &json!({}))?;
            let data = response["data"].clone();
            validate_secret(&data)?;
            json_atomic(
                &stage,
                &json!({
                    "secret_id": data["secret_id"], "secret_id_accessor": data["secret_id_accessor"],
                    "secret_id_num_uses": data["secret_id_num_uses"], "secret_id_ttl": data["secret_id_ttl"],
                }),
            )?;
            data
        }
        Err(error) => return Err(io_error(error)),
    };
    validate_secret(&data)?;
    let secret_id = text(&data["secret_id"])?;
    let secret_accessor = text(&data["secret_id_accessor"])?;
    let ledger = config_text(cfg, "ledger_path")?;
    let response = get(backend, ledger, &token)?;
    let mut state_fields = response["data"]["data"]
        .as_object()
        .cloned()
        .ok_or_else(|| fail(FAILED))?;
    if state_fields.get("phase").and_then(Value::as_str) != Some("active")
        || state_fields.get("rotation_request") != Some(request)
    {
        return Err(fail(
            "machine rotation changed during unwrap; retain the existing credential",
        ));
    }
    if state_fields.get("rotation_phase").and_then(Value::as_str) == Some("pending") {
        state_fields.insert("rotation_phase".into(), json!("staged"));
        state_fields.insert("rotation_secret_id_accessor".into(), json!(secret_accessor));
        state_fields.insert("rotation_wrapper_token".into(), json!(""));
        post(
            backend,
            ledger,
            Some(&token),
            &json!({"options": {"cas": response["data"]["metadata"]["version"].as_u64().unwrap_or(0)}, "data": state_fields}),
        )?;
    } else if state_fields.get("rotation_phase").and_then(Value::as_str) != Some("staged")
        || state_fields
            .get("rotation_secret_id_accessor")
            .and_then(Value::as_str)
            != Some(secret_accessor)
    {
        return Err(fail("machine rotation stage conflicts with backend state"));
    }
    let role_id = fs::read_to_string(base.join("role-id")).map_err(io_error)?;
    let login = post(
        backend,
        "auth/approle/login",
        None,
        &json!({"role_id": role_id.trim(), "secret_id": secret_id}),
    )?;
    if !nonempty(&login["auth"]["client_token"]) {
        return Err(fail("rotated machine credential login failed"));
    }
    machine_token(backend, text(&login["auth"]["client_token"])?, role)?;
    secret_atomic(&base.join("secret-id-accessor"), secret_accessor.as_bytes())?;
    secret_atomic(&base.join("secret-id"), secret_id.as_bytes())?;
    common::run(
        ["/usr/bin/systemctl", "restart", "xenkeep-agent.service"],
        RunOpts {
            timeout: Duration::from_secs(30),
            ..RunOpts::default()
        },
    )
    .map_err(|_| fail("machine Agent restart failed; retain both revocation handles"))?;
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Ok(candidate) = fs::read_to_string("/run/xenkeep/token")
            && let Ok(accessor) = machine_token(backend, candidate.trim(), role)
            && accessor != old_accessor
        {
            let updates = json!({
                "rotation_ack": request_id, "rotation_phase": "acknowledged",
                "rotation_secret_id_accessor": secret_accessor, "rotation_token_accessor": accessor,
                "rotation_wrapper_token": "",
            })
            .as_object()
            .cloned()
            .ok_or_else(|| fail(FAILED))?;
            return Ok(Rotation {
                token: candidate.trim().to_owned(),
                accessor,
                updates: Some(updates),
            });
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(fail(
        "rotated Agent credential was not verified; retain old backend handles",
    ))
}

fn install_agent(cfg: &Value, base: &Path) -> Result<(), Incident> {
    let binary = Path::new("/usr/local/bin/bao");
    let stamp = base.join("agent-digest.json");
    let expected = config_text(cfg, "agent_archive_sha256")?.to_ascii_lowercase();
    if binary.is_file() && stamp.is_file() {
        let known = read_json(&stamp)?;
        let actual = file_digest(binary)?;
        if known["archive"].as_str() == Some(&expected) && known["binary"].as_str() == Some(&actual)
        {
            return Ok(());
        }
    }
    let work = tempfile::tempdir_in(base).map_err(io_error)?;
    let archive_path = work.path().join("agent.tar.gz");
    artifact::fetch(
        &Pin {
            version: String::new(),
            url: config_text(cfg, "agent_archive_url")?.to_owned(),
            sha256: expected.clone(),
        },
        &archive_path,
    )?;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(
        File::open(&archive_path).map_err(io_error)?,
    ));
    let mut selected = None;
    for (index, entry) in archive.entries().map_err(io_error)?.enumerate() {
        if index > 256 {
            return Err(fail("Agent archive contains too many entries"));
        }
        let mut entry = entry.map_err(io_error)?;
        let name = entry.path().map_err(io_error)?;
        if name == Path::new("bao") || name == Path::new("./bao") {
            if selected.is_some()
                || !entry.header().entry_type().is_file()
                || entry.size() == 0
                || entry.size() > 256 * 1024 * 1024
            {
                return Err(fail("Agent archive contains invalid executable"));
            }
            let mut output = tempfile::Builder::new()
                .prefix(".bao-")
                .tempfile_in(binary.parent().ok_or_else(|| fail(FAILED))?)
                .map_err(io_error)?;
            std::io::copy(&mut entry, &mut output).map_err(io_error)?;
            selected = Some(output);
        }
    }
    let executable = selected.ok_or_else(|| fail("approved archive has no bao executable"))?;
    executable
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o755))
        .map_err(io_error)?;
    executable.as_file().sync_all().map_err(io_error)?;
    executable.persist(binary).map_err(|_| fail(FAILED))?;
    sync_directory(binary.parent().ok_or_else(|| fail(FAILED))?)?;
    json_atomic(
        &stamp,
        &json!({"archive": expected, "binary": file_digest(binary)?}),
    )
}

fn file_digest(path: &Path) -> Result<String, Incident> {
    let mut file = File::open(path).map_err(io_error)?;
    let mut digest = Sha256::new();
    let mut bytes = [0_u8; 65536];
    loop {
        let count = file.read(&mut bytes).map_err(io_error)?;
        if count == 0 {
            break;
        }
        digest.update(&bytes[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}

fn install_certificate(base: &Path) -> Result<(), Incident> {
    let issuance = base.join("tls/issuance.json");
    if !issuance.exists() {
        return Ok(());
    }
    let data = read_json(&issuance)?;
    if ["certificate", "private_key", "issuing_ca", "serial_number"]
        .iter()
        .any(|key| {
            !data[*key]
                .as_str()
                .is_some_and(|value| !value.trim().is_empty() && !value.contains('\0'))
        })
    {
        return Err(fail("certificate response incomplete"));
    }
    let certificate = format!(
        "{}\n{}",
        text(&data["certificate"])?,
        text(&data["issuing_ca"])?
    );
    let files = [
        ("private-key.pem", "server.key", text(&data["private_key"])?),
        ("certificate.pem", "server.crt", certificate.as_str()),
        ("ca.pem", "ca.crt", text(&data["issuing_ca"])?),
    ];
    common::directory(Path::new("/etc/xenkeep/tls"), "root", 0o700)?;
    for (local, target, contents) in files {
        secret_atomic(&base.join("tls").join(local), contents.as_bytes())?;
        common::atomic(
            Path::new("/etc/xenkeep/tls").join(target),
            contents.as_bytes(),
            0o600,
            "root",
        )?;
        if Path::new("/etc/caddy/tls").is_dir() {
            common::atomic(
                Path::new("/etc/caddy/tls").join(target),
                contents.as_bytes(),
                0o600,
                "caddy",
            )?;
        }
    }
    Ok(())
}

fn remove_missing_ok(path: &Path) -> Result<(), Incident> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(error)),
    }
}

fn render_bootstrap(base: &Path) -> Result<(), Incident> {
    let source = base.join("rendered/keycloak-bootstrap.json");
    let target = Path::new("/etc/keycloak/bootstrap.env");
    if Path::new("/etc/keycloak/.bootstrap-complete").exists() {
        remove_missing_ok(target)?;
    } else if source.exists() {
        let data = read_json(&source)?;
        if data.as_object().is_none_or(|data| {
            data.len() != 2
                || !data.get("username").is_some_and(nonempty)
                || !data.get("password").is_some_and(nonempty)
        }) {
            return Err(fail("invalid Keycloak bootstrap credential"));
        }
        let quoted =
            |value: &str| format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""));
        let contents = format!(
            "KC_BOOTSTRAP_ADMIN_USERNAME={}\nKC_BOOTSTRAP_ADMIN_PASSWORD={}\n",
            quoted(text(&data["username"])?),
            quoted(text(&data["password"])?)
        );
        common::directory(Path::new("/etc/keycloak"), "root", 0o700)?;
        common::atomic(target, contents.as_bytes(), 0o600, "root")?;
    }
    Ok(())
}

fn register(
    cfg: &Value,
    base: &Path,
    token_file: &Path,
    backend: &impl Backend,
) -> Result<(), Incident> {
    if !token_file.exists() {
        return Ok(());
    }
    let token = fs::read_to_string(token_file)
        .map_err(io_error)?
        .trim()
        .to_owned();
    let own = get(backend, "auth/token/lookup-self", &token)?;
    if !nonempty(&own["data"]["accessor"]) {
        return Err(fail("Agent token accessor unavailable"));
    }
    let path = config_text(cfg, "ledger_path")?;
    let mut current = get(backend, path, &token)?;
    let fields = current["data"]["data"]
        .as_object()
        .ok_or_else(|| fail(FAILED))?;
    if fields.get("phase").and_then(Value::as_str) != Some("active") {
        return Err(fail(
            "machine ledger is not active; issuance registration refused",
        ));
    }
    let rotation = rotate_secret_id(
        cfg,
        base,
        backend,
        token,
        fields,
        text(&own["data"]["accessor"])?.to_owned(),
    )?;
    if rotation.updates.is_some() {
        current = get(backend, path, &rotation.token)?;
    }
    let version = current["data"]["metadata"]["version"].as_u64().unwrap_or(0);
    let mut fields = current["data"]["data"]
        .as_object()
        .cloned()
        .ok_or_else(|| fail(FAILED))?;
    let secret_accessor = fs::read_to_string(base.join("secret-id-accessor")).map_err(io_error)?;
    let mut incoming = Map::new();
    incoming.insert(
        format!("secret_id:{}", secret_accessor.trim()),
        json!("issued"),
    );
    incoming.insert(format!("token:{}", rotation.accessor), json!("issued"));
    let issuance = base.join("tls/issuance.json");
    if issuance.exists() {
        let data = read_json(&issuance)?;
        if !nonempty(&data["serial_number"])
            || !text(&data["serial_number"])?
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b':')
        {
            return Err(fail("issued certificate serial invalid"));
        }
        incoming.insert(
            format!(
                "certificate:{}",
                text(&data["serial_number"])?.to_ascii_lowercase()
            ),
            json!("issued"),
        );
    }
    let rotated = rotation.updates.is_some();
    if let Some(updates) = rotation.updates {
        incoming.extend(updates);
    }
    if incoming
        .iter()
        .all(|(key, value)| fields.get(key) == Some(value))
    {
        return Ok(());
    }
    fields.extend(incoming);
    post(
        backend,
        path,
        Some(&rotation.token),
        &json!({"options": {"cas": version}, "data": fields}),
    )?;
    if rotated {
        clear_rotation_stage(base)?;
    }
    Ok(())
}

fn reload_units(cfg: &Value) -> Result<BTreeSet<String>, Incident> {
    const ALLOWED: [&str; 6] = [
        "keycloak.service",
        "grafana-server.service",
        "prometheus.service",
        "loki.service",
        "alloy.service",
        "caddy.service",
    ];
    let reload = cfg["reload_services"]
        .as_array()
        .ok_or_else(|| fail("unapproved service reload refused"))?;
    let mut services = BTreeSet::from(["caddy.service".to_owned()]);
    for service in reload {
        let service = service
            .as_str()
            .filter(|service| ALLOWED.contains(service))
            .ok_or_else(|| fail("unapproved service reload refused"))?;
        services.insert(service.to_owned());
    }
    if let Some(unit) = cfg.get("reload_unit").filter(|unit| !unit.is_null()) {
        let unit = unit
            .as_str()
            .ok_or_else(|| fail("unapproved service reload refused"))?;
        let stem = unit
            .strip_suffix(".service")
            .ok_or_else(|| fail("unapproved service reload refused"))?;
        if stem.is_empty()
            || stem.len() > 247
            || !stem.as_bytes()[0].is_ascii_lowercase() && !stem.as_bytes()[0].is_ascii_digit()
            || !stem.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.@-".contains(&byte)
            })
        {
            return Err(fail("unapproved service reload refused"));
        }
        services.insert(unit.to_owned());
    }
    Ok(services)
}

fn reload(cfg: &Value) -> Result<(), Incident> {
    for service in reload_units(cfg)? {
        let loaded = common::run_output(
            [
                "/usr/bin/systemctl",
                "show",
                "--property=LoadState",
                "--value",
                &service,
            ],
            RunOpts {
                timeout: Duration::from_secs(10),
                ..RunOpts::default()
            },
        );
        if loaded.is_ok_and(|output| output.stdout.trim_ascii() == b"not-found") {
            continue;
        }
        common::run(
            ["/usr/bin/systemctl", "reload-or-restart", &service],
            RunOpts {
                timeout: Duration::from_secs(30),
                ..RunOpts::default()
            },
        )
        .map_err(|_| fail("allowlisted service reload failed"))?;
    }
    Ok(())
}

pub fn dispatch(command: &str) -> Result<(), Incident> {
    if !rustix::process::geteuid().is_root() {
        return Err(fail("guest enrollment requires root"));
    }
    let base = Path::new(BASE);
    common::directory(base, "root", 0o700)?;
    let lock = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(base.join("lock"))
        .map_err(io_error)?;
    lock.lock().map_err(io_error)?;
    let cfg = read_json(Path::new("/etc/xenkeep/guest.json"))?;
    if !matches!(command, "install" | "register" | "reload") {
        return Err(fail("unknown guest enrollment operation"));
    }
    let backend = HttpBackend {
        client: std::cell::OnceCell::new(),
        address: config_text(&cfg, "backend_addr")?.to_owned(),
    };
    match command {
        "install" => {
            install_agent(&cfg, base)?;
            enroll(&cfg, base, &backend)
        }
        "register" => register(&cfg, base, Path::new("/run/xenkeep/token"), &backend),
        "reload" => {
            install_certificate(base)?;
            render_bootstrap(base)?;
            register(&cfg, base, Path::new("/run/xenkeep/token"), &backend)?;
            reload(&cfg)
        }
        _ => Err(fail("unknown guest enrollment operation")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn lookup_data(expected: &str) -> Value {
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let mut days = seconds / 86400;
        let mut year = 1970;
        loop {
            let count = if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                366
            } else {
                365
            };
            if days < count {
                break;
            }
            days -= count;
            year += 1;
        }
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let months = [
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        let mut month = 0;
        while days >= months[month] {
            days -= months[month];
            month += 1;
        }
        let timestamp = format!(
            "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            month + 1,
            days + 1,
            seconds % 86400 / 3600,
            seconds % 3600 / 60,
            seconds % 60
        );
        json!({"creation_path": expected, "creation_ttl": 600, "creation_time": timestamp})
    }

    fn reusable_secret() -> Value {
        json!({"secret_id": "durable-machine-id", "secret_id_accessor": "secretid-accessor", "secret_id_num_uses": 0, "secret_id_ttl": 0})
    }

    #[test]
    fn guest_rejects_wrong_path_expiry_and_single_use_machine_credentials() {
        let expected = "auth/approle/role/vm-test/secret-id";
        let now = creation_time("2026-12-07T12:00:00Z").expect("timestamp");
        let good = json!({"creation_path": expected, "creation_ttl": 600, "creation_time": "2026-12-07T12:00:00+00:00"});
        validate_lookup(&good, expected, now).expect("valid lookup");
        for (key, value) in [
            ("creation_path", json!("auth/other")),
            ("creation_ttl", json!(0)),
            ("creation_time", json!("2026-12-07T11:49:59Z")),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(validate_lookup(&bad, expected, now).is_err());
        }
        assert!(validate_lookup(&json!({}), expected, now).is_err());
        let valid = reusable_secret();
        validate_secret(&valid).expect("reusable credential");
        assert!(validate_secret(&json!({})).is_err());
        for (key, value) in [
            ("secret_id", json!("")),
            ("secret_id_num_uses", json!(1)),
            ("secret_id_ttl", json!(600)),
            ("secret_id_num_uses", json!(false)),
        ] {
            let mut bad = valid.clone();
            bad[key] = value;
            assert!(validate_secret(&bad).is_err());
        }
        assert_eq!(creation_time("1970-01-01T00:00:00Z"), Some(0.0));
        assert_eq!(
            creation_time("2026-12-07T19:00:00.25+07:00"),
            Some(now + 0.25)
        );
        assert!(creation_time("2026-02-29T00:00:00Z").is_none());
        assert!(creation_time("2026-12-07T12:00:00").is_none());
    }

    #[test]
    fn guest_commits_durable_secretid_and_never_replays_ambiguous_unwrap() {
        let directory = tempfile::tempdir().expect("state");
        let base = directory.path();
        fs::write(base.join("wrapping-token"), "single-use-wrapper").expect("wrapper");
        let calls = RefCell::new(Vec::new());
        let cfg = json!({"wrapping_creation_path": "auth/approle/role/vm-test/secret-id"});
        let backend = |method: &str, path: &str, body: Option<&Value>, token: Option<&str>| {
            assert_eq!(method, "POST");
            assert_eq!(token, Some("single-use-wrapper"));
            assert_eq!(body, Some(&json!({})));
            calls.borrow_mut().push(path.to_owned());
            Ok(if path == "sys/wrapping/lookup" {
                json!({"data": lookup_data(cfg["wrapping_creation_path"].as_str().expect("path"))})
            } else {
                assert!(base.join("unwrap-attempted").is_file());
                assert!(!base.join("wrapping-token").exists());
                json!({"data": {"secret_id": "durable-id", "secret_id_accessor": "separate-accessor", "secret_id_num_uses": 0, "secret_id_ttl": 0}})
            })
        };
        enroll(&cfg, base, &backend).expect("enroll");
        assert_eq!(
            fs::read_to_string(base.join("secret-id")).expect("secret"),
            "durable-id"
        );
        assert_eq!(
            fs::metadata(base.join("secret-id")).expect("mode").mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(base.join("secret-id-accessor"))
                .expect("mode")
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_to_string(base.join("secret-id-accessor")).expect("accessor"),
            "separate-accessor"
        );
        assert!(!base.join("wrapping-token").exists());
        assert_eq!(
            *calls.borrow(),
            ["sys/wrapping/lookup", "sys/wrapping/unwrap"]
        );
        enroll(&cfg, base, &backend).expect("idempotent enrollment");
        assert_eq!(calls.borrow().len(), 2);
        fs::write(base.join("wrapping-token"), "replacement-wrapper").expect("wrapper");
        assert!(enroll(&cfg, base, &backend).is_err());
        assert_eq!(
            fs::read_to_string(base.join("secret-id")).expect("secret"),
            "durable-id"
        );

        let directory = tempfile::tempdir().expect("state");
        let base = directory.path();
        fs::write(base.join("wrapping-token"), "single-use-wrapper").expect("wrapper");
        let unwraps = RefCell::new(Vec::new());
        let backend = |_: &str, path: &str, _: Option<&Value>, _: Option<&str>| {
            if path == "sys/wrapping/lookup" {
                return Ok(
                    json!({"data": lookup_data(cfg["wrapping_creation_path"].as_str().expect("path"))}),
                );
            }
            unwraps.borrow_mut().push(path.to_owned());
            Err(fail("ambiguous timeout"))
        };
        for _ in 0..2 {
            assert!(enroll(&cfg, base, &backend).is_err());
        }
        assert_eq!(*unwraps.borrow(), ["sys/wrapping/unwrap"]);
        assert!(!base.join("secret-id").exists());
    }

    #[test]
    fn guest_reload_unit_is_added_to_allowlisted_services() {
        assert_eq!(
            reload_units(&json!({"reload_services": [], "reload_unit": "app.service"}))
                .expect("services"),
            BTreeSet::from(["caddy.service".into(), "app.service".into()])
        );
        for unit in [
            "../x.service",
            "-x.service",
            "App.service",
            ".service",
            "app.service\n",
        ] {
            assert!(reload_units(&json!({"reload_services": [], "reload_unit": unit})).is_err());
        }
        assert!(reload_units(&json!({"reload_services": ["arbitrary.service"]})).is_err());
    }

    #[test]
    fn registration_preserves_historical_handles_and_uses_ledger_cas() {
        let directory = tempfile::tempdir().expect("state");
        let base = directory.path();
        fs::write(base.join("token"), "agent-token").expect("token");
        fs::write(base.join("secret-id-accessor"), "current-secret").expect("accessor");
        fs::create_dir(base.join("tls")).expect("tls");
        fs::write(
            base.join("tls/issuance.json"),
            br#"{"serial_number":"AB:CD"}"#,
        )
        .expect("issuance");
        let state = RefCell::new(
            json!({"phase": "active", "token:historic": "issued", "certificate:00:11": "issued"}),
        );
        let writes = RefCell::new(0);
        let backend = |method: &str, path: &str, body: Option<&Value>, token: Option<&str>| {
            assert_eq!(token, Some("agent-token"));
            if path == "auth/token/lookup-self" {
                return Ok(json!({"data": {"accessor": "current-token"}}));
            }
            assert_eq!(path, "ledger");
            if method == "GET" {
                return Ok(
                    json!({"data": {"metadata": {"version": 7}, "data": state.borrow().clone()}}),
                );
            }
            let body = body.expect("CAS body");
            assert_eq!(body["options"]["cas"], 7);
            assert_eq!(body["data"]["token:historic"], "issued");
            assert_eq!(body["data"]["certificate:00:11"], "issued");
            *state.borrow_mut() = body["data"].clone();
            *writes.borrow_mut() += 1;
            Ok(json!({}))
        };
        let cfg = json!({"ledger_path": "ledger"});
        register(&cfg, base, &base.join("token"), &backend).expect("register");
        assert_eq!(state.borrow()["certificate:ab:cd"], "issued");
        assert_eq!(state.borrow()["secret_id:current-secret"], "issued");
        assert_eq!(state.borrow()["token:current-token"], "issued");
        register(&cfg, base, &base.join("token"), &backend).expect("idempotent register");
        assert_eq!(*writes.borrow(), 1);
    }

    #[test]
    fn interrupted_rotation_reuses_validated_stage_without_replaying_unwrap() {
        let directory = tempfile::tempdir().expect("state");
        let base = directory.path();
        let request = "a".repeat(32);
        let role = format!("vm-{}", "b".repeat(64));
        let cfg = json!({"wrapping_creation_path": format!("auth/approle/role/{role}/secret-id"), "ledger_path": "ledger"});
        let fields = json!({"rotation_request": request, "rotation_phase": "pending", "rotation_wrapper_token": "rotation-wrapper"});
        let unwraps = RefCell::new(0);
        let backend = |_: &str, path: &str, _: Option<&Value>, _: Option<&str>| match path {
            "sys/wrapping/lookup" => Ok(
                json!({"data": lookup_data(cfg["wrapping_creation_path"].as_str().expect("path"))}),
            ),
            "sys/wrapping/unwrap" => {
                *unwraps.borrow_mut() += 1;
                Ok(json!({"data": reusable_secret()}))
            }
            "ledger" => Err(fail(
                "backend sealed or unavailable; retain guest credentials",
            )),
            _ => panic!("unexpected backend operation"),
        };
        for _ in 0..2 {
            assert!(
                rotate_secret_id(
                    &cfg,
                    base,
                    &backend,
                    "old-token".into(),
                    fields.as_object().expect("fields"),
                    "old-accessor".into()
                )
                .is_err()
            );
        }
        assert_eq!(*unwraps.borrow(), 1);
        validate_secret(&read_json(&base.join("rotation-secret.json")).expect("stage"))
            .expect("durable reusable stage");
        assert_eq!(
            fs::metadata(base.join("rotation-secret.json"))
                .expect("mode")
                .mode()
                & 0o777,
            0o600
        );
        clear_rotation_stage(base).expect("clear");
        assert!(!base.join("rotation-secret.json").exists());
        assert!(base.join(format!("rotation-{request}-attempted")).exists());
    }
}
