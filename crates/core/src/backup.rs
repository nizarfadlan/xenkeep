//! Encrypted paired backups. Collection/quiescence and restore-target approval belong to the caller.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result, SecretValue};

const FORMAT_VERSION: u32 = 2;
const LEGACY_FORMAT_VERSION: u32 = 1;
const MAX_DATA_BYTES: u64 = 256 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_HEADER_BYTES: u64 = 64 * 1024;
const MAX_PACKAGE_BYTES: u64 = 2 * MAX_DATA_BYTES + 4 * MAX_METADATA_BYTES + 256 + 1024 * 1024;
const FILES: [&str; 7] = [
    "raft.snap",
    "backend-config",
    "tls-material",
    "keycloak.dump",
    "postgres-globals.sql",
    "versions.lock.yaml",
    "postgres-keycloak-password",
];

#[derive(Debug)]
pub struct BackupPayload {
    pub raft_snapshot: SecretValue,
    pub backend_config: SecretValue,
    pub tls_material: SecretValue,
    pub postgres_dump: SecretValue,
    pub postgres_globals: SecretValue,
    pub versions_lock: SecretValue,
    pub postgres_keycloak_password: SecretValue,
}

impl BackupPayload {
    fn files(&self) -> [&[u8]; FILES.len()] {
        [
            self.raft_snapshot.expose_at_transport_boundary(),
            self.backend_config.expose_at_transport_boundary(),
            self.tls_material.expose_at_transport_boundary(),
            self.postgres_dump.expose_at_transport_boundary(),
            self.postgres_globals.expose_at_transport_boundary(),
            self.versions_lock.expose_at_transport_boundary(),
            self.postgres_keycloak_password
                .expose_at_transport_boundary(),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitBackupReference {
    pub address: String,
    pub mount: String,
    pub key: String,
    pub token_ref: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupSeal {
    Shamir,
    Transit,
}

/// Independent capture times record the pair's provenance, not cross-system atomicity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupCapture {
    pub raft_snapshot_unix: u64,
    pub postgres_dump_unix: u64,
    pub seal_type: BackupSeal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    pub format_version: u32,
    pub source_deployment: String,
    pub source_cluster_id: String,
    pub created_at_unix: u64,
    pub capture: BackupCapture,
    pub component_versions: BTreeMap<String, String>,
    pub sha256: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transit: Option<TransitBackupReference>,
}

impl BackupManifest {
    /// The manifest itself is encrypted; this deterministic name contains only hashes and time.
    pub fn file_name(&self) -> Result<String> {
        validate_manifest(self)?;
        let encoded = serde_json::to_vec(self).map_err(|_| invalid("invalid backup manifest"))?;
        Ok(format!(
            "xenkeep-{}-{:020}-{}.age",
            digest(self.source_deployment.as_bytes()),
            self.created_at_unix,
            digest(&encoded)
        ))
    }
}

fn native_recipients(recipients: &[String]) -> Result<Vec<age::x25519::Recipient>> {
    recipients
        .iter()
        .map(|recipient| {
            if recipient.len() > 128 {
                return Err(invalid("invalid native age recipient"));
            }
            recipient
                .parse()
                .map_err(|_| invalid("invalid native age recipient"))
        })
        .collect()
}

pub fn age_armor(plaintext: &[u8], recipients: &[String]) -> Result<String> {
    if recipients.is_empty() || recipients.len() > 32 {
        return Err(invalid("invalid native age recipient"));
    }
    let recipients = native_recipients(recipients)?;
    let encryptor = age::Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| recipient as &dyn age::Recipient),
    )
    .map_err(|_| transport("cannot encrypt custody material"))?;
    let mut encrypted = Vec::new();
    let armored =
        age::armor::ArmoredWriter::wrap_output(&mut encrypted, age::armor::Format::AsciiArmor)
            .map_err(|_| transport("cannot encrypt custody material"))?;
    let mut writer = encryptor
        .wrap_output(armored)
        .map_err(|_| transport("cannot encrypt custody material"))?;
    writer
        .write_all(plaintext)
        .map_err(|_| transport("cannot encrypt custody material"))?;
    writer
        .finish()
        .and_then(|armor| armor.finish())
        .map_err(|_| transport("cannot encrypt custody material"))?;
    String::from_utf8(encrypted).map_err(|_| transport("cannot encrypt custody material"))
}

/// Write a complete age-encrypted tar package to an existing private directory.
/// Only native age X25519 recipients are accepted. No plaintext file or sidecar is written.
/// A filename collision fails instead of replacing the existing recovery artifact.
pub fn create_encrypted_backup(
    output_dir: &Path,
    recipients: &[String],
    source_deployment: &str,
    source_cluster_id: &str,
    transit: Option<TransitBackupReference>,
    capture: BackupCapture,
    payload: BackupPayload,
) -> Result<BackupManifest> {
    private_directory(output_dir)?;
    if source_deployment.is_empty()
        || source_deployment.len() > 256
        || source_deployment.chars().any(char::is_control)
    {
        return Err(invalid("invalid backup source deployment identity"));
    }
    if source_cluster_id.is_empty()
        || source_cluster_id.len() > 256
        || source_cluster_id.chars().any(char::is_control)
    {
        return Err(invalid("invalid backup source cluster identity"));
    }
    if recipients.is_empty() || recipients.len() > 32 {
        return Err(invalid(
            "backup requires between one and 32 explicit age recipients",
        ));
    }
    let recipients = native_recipients(recipients)?;
    let files = payload.files();
    validate_payload(&files)?;
    let manifest = BackupManifest {
        format_version: FORMAT_VERSION,
        source_deployment: source_deployment.into(),
        source_cluster_id: source_cluster_id.into(),
        created_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("system clock cannot timestamp a backup"))?
            .as_secs(),
        capture,
        component_versions: component_versions(files[5])?,
        sha256: FILES
            .iter()
            .zip(files)
            .map(|(name, bytes)| ((*name).into(), digest(bytes)))
            .collect(),
        transit,
    };
    let destination = output_dir.join(manifest.file_name()?);
    let encoded = serde_json::to_vec(&manifest).map_err(|_| invalid("invalid backup manifest"))?;
    if encoded.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(invalid("backup manifest exceeds its size limit"));
    }
    let encryptor = age::Encryptor::with_recipients(
        recipients
            .iter()
            .map(|recipient| recipient as &dyn age::Recipient),
    )
    .map_err(|_| invalid("age recipient encryption could not be configured"))?;
    let mut temporary = tempfile::NamedTempFile::with_prefix_in(".xenkeep-encrypted-", output_dir)
        .map_err(|_| transport("cannot create encrypted backup staging file"))?;
    {
        let bounded = BoundedWriter {
            inner: temporary.as_file_mut(),
            written: 0,
        };
        let encrypted = encryptor
            .wrap_output(bounded)
            .map_err(|_| transport("cannot initialize encrypted backup output"))?;
        let mut archive = tar::Builder::new(encrypted);
        append(&mut archive, "manifest.json", &encoded)?;
        for (name, bytes) in FILES.iter().zip(files) {
            append(&mut archive, name, bytes)?;
        }
        archive
            .into_inner()
            .and_then(|encrypted| encrypted.finish())
            .and_then(|mut bounded| bounded.flush())
            .map_err(|_| transport("cannot finish encrypted paired backup"))?;
    }
    temporary
        .as_file()
        .sync_all()
        .map_err(|_| transport("cannot synchronize encrypted backup"))?;
    temporary.persist_noclobber(&destination).map_err(|error| {
        if error.error.kind() == io::ErrorKind::AlreadyExists {
            Error::Conflict("backup output already exists; it was not overwritten".into())
        } else {
            transport("cannot publish encrypted backup without overwriting")
        }
    })?;
    File::open(output_dir)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| {
            Error::AmbiguousOutcome(
                "backup was published but directory synchronization failed; preserve the artifact"
                    .into(),
            )
        })?;
    Ok(manifest)
}

/// Decrypt and verify every component without extracting to disk.
/// `identity` is native age secret-key material, not a path or an implicit key lookup.
/// This does not approve a restore target or attest that Transit custody is recoverable.
pub fn read_encrypted_backup(
    path: &Path,
    identity: &str,
) -> Result<(BackupManifest, BackupPayload)> {
    if identity.len() > 128 {
        return Err(invalid("invalid native age identity"));
    }
    let identity: age::x25519::Identity = identity
        .trim()
        .parse()
        .map_err(|_| invalid("invalid native age identity"))?;
    let mut file = File::open(path).map_err(|_| transport("cannot open encrypted backup"))?;
    let metadata = file
        .metadata()
        .map_err(|_| transport("cannot inspect encrypted backup"))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_PACKAGE_BYTES {
        return Err(invalid(
            "encrypted backup is empty, oversized, or not a regular file",
        ));
    }
    // Bound the age header separately so attacker-controlled recipient stanzas cannot grow unbounded.
    let mut prefix = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_HEADER_BYTES)
        .read_to_end(&mut prefix)
        .map_err(|_| invalid("cannot read encrypted backup header"))?;
    let header_end = prefix
        .windows(5)
        .position(|window| window == b"\n--- ")
        .and_then(|position| {
            prefix[position + 5..]
                .iter()
                .position(|byte| *byte == b'\n')
        });
    if header_end.is_none() {
        return Err(invalid("invalid or oversized age header"));
    }
    file.rewind()
        .map_err(|_| transport("cannot read encrypted backup"))?;
    let decryptor = age::Decryptor::new(file.take(MAX_PACKAGE_BYTES + 1))
        .map_err(|_| invalid("invalid encrypted backup"))?;
    if decryptor.is_scrypt() {
        return Err(invalid(
            "backup requires recipient encryption, not a passphrase",
        ));
    }
    let decrypted = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| invalid("backup identity does not decrypt this package"))?;
    let mut archive = tar::Archive::new(CountedReader {
        inner: decrypted,
        read: 0,
    });
    let mut members = Vec::with_capacity(FILES.len() + 1);
    let mut expected_archive_size = 1024;
    {
        let mut entries = archive
            .entries()
            .map_err(|_| invalid("invalid backup archive"))?
            .raw(true);
        for (index, expected) in std::iter::once("manifest.json").chain(FILES).enumerate() {
            let mut entry = entries
                .next()
                .ok_or_else(|| invalid("backup is missing a required component"))?
                .map_err(|_| invalid("backup archive is truncated or corrupt"))?;
            let limit = if index == 0 {
                MAX_MANIFEST_BYTES
            } else {
                file_limit(expected)
            };
            if !entry.header().entry_type().is_file()
                || entry.path_bytes().as_ref() != expected.as_bytes()
                || entry.size() == 0
                || entry.size() > limit
            {
                return Err(invalid(
                    "backup has an invalid, missing, or oversized component",
                ));
            }
            let expected_size = entry.size();
            expected_archive_size += 512 + expected_size.div_ceil(512) * 512;
            let mut bytes = Vec::with_capacity(expected_size as usize);
            entry
                .read_to_end(&mut bytes)
                .map_err(|_| invalid("backup component authentication failed"))?;
            if bytes.len() as u64 != expected_size {
                return Err(invalid("backup component is truncated"));
            }
            members.push(bytes);
        }
        if entries
            .next()
            .transpose()
            .map_err(|_| invalid("invalid backup archive trailer"))?
            .is_some()
        {
            return Err(invalid(
                "backup contains unexpected or duplicate components",
            ));
        }
    }
    // Read to authenticated age EOF even though tar stops at its first end marker.
    let mut tail = Vec::new();
    let mut decrypted = archive.into_inner();
    decrypted
        .by_ref()
        .take(1025)
        .read_to_end(&mut tail)
        .map_err(|_| invalid("backup authentication failed or package is truncated"))?;
    if decrypted.read != expected_archive_size
        || tail.len() > 1024
        || tail.iter().any(|byte| *byte != 0)
    {
        return Err(invalid("backup contains an invalid archive trailer"));
    }
    let manifest: BackupManifest =
        serde_json::from_slice(&members[0]).map_err(|_| invalid("invalid backup manifest"))?;
    validate_manifest(&manifest)?;
    for (name, bytes) in FILES.iter().zip(&members[1..]) {
        if manifest.sha256.get(*name) != Some(&digest(bytes)) {
            return Err(invalid("backup component digest mismatch"));
        }
    }
    let mut members = members.into_iter();
    members.next();
    let mut next_secret = || SecretValue::new(members.next().expect("verified archive components"));
    let payload = BackupPayload {
        raft_snapshot: next_secret(),
        backend_config: next_secret(),
        tls_material: next_secret(),
        postgres_dump: next_secret(),
        postgres_globals: next_secret(),
        versions_lock: next_secret(),
        postgres_keycloak_password: next_secret(),
    };
    let files = payload.files();
    validate_payload(&files)?;
    if component_versions(files[5])? != manifest.component_versions {
        return Err(invalid(
            "backup versions do not match the integrity-checked version lock",
        ));
    }
    Ok((manifest, payload))
}

/// Prune this deployment's canonical package filenames, keeping the newest `retain_count`
/// and always retaining the package just written by the caller.
/// The caller must invoke this only after a successful create-new write and fsync.
/// Old ciphertext is not decrypted or claimed verified; unrelated names and symlinks are untouched.
pub fn retain_backups(
    directory: &Path,
    source_deployment: &str,
    retain_count: usize,
    keep_file_name: &str,
) -> Result<usize> {
    private_directory(directory)?;
    if retain_count == 0 {
        return Err(invalid("backup retention count must be positive"));
    }
    let prefix = format!("xenkeep-{}-", digest(source_deployment.as_bytes()));
    if !keep_file_name.starts_with(&prefix) || !keep_file_name.ends_with(".age") {
        return Err(invalid(
            "retention must preserve a canonical package for this deployment",
        ));
    }
    let mut candidates = Vec::new();
    let mut found_keep = false;
    for (index, entry) in fs::read_dir(directory)
        .map_err(|_| transport("cannot inspect backup retention directory"))?
        .enumerate()
    {
        if index >= 4096 {
            return Err(invalid(
                "backup retention directory exceeds its entry limit",
            ));
        }
        let entry = entry.map_err(|_| transport("cannot inspect backup retention entry"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(suffix) = name
            .strip_prefix(&prefix)
            .and_then(|name| name.strip_suffix(".age"))
        else {
            continue;
        };
        let Some((timestamp, hash)) = suffix.split_once('-') else {
            continue;
        };
        if timestamp.len() != 20
            || !timestamp.bytes().all(|byte| byte.is_ascii_digit())
            || hash.len() != 64
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || !entry
                .file_type()
                .map_err(|_| transport("cannot inspect backup retention entry"))?
                .is_file()
        {
            continue;
        }
        let Ok(timestamp) = timestamp.parse::<u64>() else {
            continue;
        };
        if timestamp == 0 {
            continue;
        }
        let keep = name == keep_file_name;
        found_keep |= keep;
        candidates.push((timestamp, keep, entry.path()));
    }
    if !found_keep {
        return Err(invalid(
            "new encrypted backup is missing from the retention directory",
        ));
    }
    candidates.sort_unstable_by(|left, right| {
        (left.1, left.0, &left.2).cmp(&(right.1, right.0, &right.2))
    });
    let remove_count = candidates.len().saturating_sub(retain_count);
    for (_, _, path) in candidates.into_iter().take(remove_count) {
        fs::remove_file(path).map_err(|_| transport("cannot remove expired backup package"))?;
    }
    if remove_count > 0 {
        File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| transport("cannot synchronize backup retention changes"))?;
    }
    Ok(remove_count)
}

#[derive(Deserialize)]
struct VersionLock {
    format: u32,
    components: BTreeMap<String, LockedComponent>,
}

#[derive(Deserialize)]
struct LockedComponent {
    version: String,
}

fn component_versions(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let lock: VersionLock =
        serde_yaml::from_slice(bytes).map_err(|_| invalid("invalid backup version lock"))?;
    if lock.format != 1 || lock.components.len() > 64 {
        return Err(invalid("unsupported backup version lock"));
    }
    let versions = lock
        .components
        .into_iter()
        .map(|(name, component)| (name, component.version))
        .collect();
    validate_versions(&versions)?;
    Ok(versions)
}

fn validate_versions(versions: &BTreeMap<String, String>) -> Result<()> {
    if versions.len() > 64 {
        return Err(invalid("backup version lock exceeds its component limit"));
    }
    for required in ["keycloak", "postgresql"] {
        if !versions.contains_key(required) {
            return Err(invalid(
                "backup version lock is missing a required component",
            ));
        }
    }
    if !versions.contains_key("openbao") && !versions.contains_key("vault") {
        return Err(invalid(
            "backup version lock is missing the secrets backend",
        ));
    }
    for (name, version) in versions {
        let (numeric, build) = version
            .split_once('+')
            .map_or((version.as_str(), None), |(numeric, build)| {
                (numeric, Some(build))
            });
        let numbers: Vec<_> = numeric.split('.').collect();
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || version.len() > 64
            || !(2..=4).contains(&numbers.len())
            || numbers.iter().any(|number| {
                number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit())
            })
            || build.is_some_and(|build| {
                build.is_empty()
                    || !build
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
            })
        {
            return Err(invalid(
                "backup component versions must be exact release versions",
            ));
        }
    }
    if !versions["keycloak"].starts_with("26.")
        || !versions["postgresql"].starts_with("18.")
        || versions
            .get("openbao")
            .is_some_and(|version| !version.starts_with("2."))
    {
        return Err(invalid(
            "backup contains unsupported component major versions",
        ));
    }
    Ok(())
}

fn validate_payload(files: &[&[u8]; FILES.len()]) -> Result<()> {
    for (name, bytes) in FILES.iter().zip(files) {
        if bytes.is_empty() || bytes.len() as u64 > file_limit(name) {
            return Err(invalid(
                "backup requires every nonempty component within its size limit",
            ));
        }
    }
    if !files[3].starts_with(b"PGDMP") || files[3].len() <= 5 {
        return Err(invalid(
            "backup requires a PostgreSQL custom-format database dump",
        ));
    }
    let password = files[6];
    if !(32..=256).contains(&password.len())
        || !password
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(byte))
    {
        return Err(invalid(
            "backup requires a 32–256 byte URL-safe Keycloak database password",
        ));
    }
    Ok(())
}

fn validate_manifest(manifest: &BackupManifest) -> Result<()> {
    if !matches!(
        manifest.format_version,
        LEGACY_FORMAT_VERSION | FORMAT_VERSION
    ) || manifest.created_at_unix == 0
        || manifest.capture.raft_snapshot_unix == 0
        || manifest.capture.postgres_dump_unix == 0
        || manifest.source_deployment.is_empty()
        || manifest.source_deployment.len() > 256
        || manifest.source_deployment.chars().any(char::is_control)
        || manifest.source_cluster_id.is_empty()
        || manifest.source_cluster_id.len() > 256
        || manifest.source_cluster_id.chars().any(char::is_control)
        || manifest.sha256.len() != FILES.len()
    {
        return Err(invalid("invalid or unsupported backup manifest"));
    }
    if (manifest.format_version == LEGACY_FORMAT_VERSION
        || manifest.capture.seal_type == BackupSeal::Transit)
        != manifest.transit.is_some()
    {
        return Err(invalid(
            "backup Transit reference does not match its seal type",
        ));
    }
    for name in FILES {
        if !manifest.sha256.get(name).is_some_and(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }) {
            return Err(invalid(
                "backup manifest has invalid or missing component digests",
            ));
        }
    }
    validate_versions(&manifest.component_versions)?;
    if let Some(transit) = &manifest.transit {
        if transit.address.len() > 2048 {
            return Err(invalid("backup Transit address exceeds its size limit"));
        }
        let address = url::Url::parse(&transit.address)
            .map_err(|_| invalid("backup requires a valid Transit reference"))?;
        if address.scheme() != "https"
            || address.host_str().is_none()
            || !address.username().is_empty()
            || address.password().is_some()
            || address.query().is_some()
            || address.fragment().is_some()
            || !matches!(address.path(), "" | "/")
            || [&transit.mount, &transit.key, &transit.token_ref]
                .iter()
                .any(|value| {
                    value.is_empty() || value.len() > 256 || value.chars().any(char::is_control)
                })
            || !transit
                .token_ref
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/@".contains(&byte))
            || transit.token_ref.split('/').any(|part| part == "..")
            || [&transit.mount, &transit.key].iter().any(|value| {
                !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
            })
        {
            return Err(invalid(
                "backup requires a credential-free HTTPS Transit reference",
            ));
        }
    }
    Ok(())
}

fn file_limit(name: &str) -> u64 {
    match name {
        "raft.snap" | "keycloak.dump" => MAX_DATA_BYTES,
        "postgres-keycloak-password" => 256,
        _ => MAX_METADATA_BYTES,
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn append<W: Write>(archive: &mut tar::Builder<W>, name: &str, bytes: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    archive
        .append_data(&mut header, name, bytes)
        .map_err(|_| transport("cannot encrypt paired backup component"))
}

fn private_directory(path: &Path) -> Result<()> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| transport("backup directory must already exist"))?;
    if !metadata.is_dir() {
        return Err(invalid(
            "backup destination must be a private directory, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid("backup directory permissions must be owner-only"));
        }
    }
    Ok(())
}

struct CountedReader<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for CountedReader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(bytes)?;
        self.read += read as u64;
        Ok(read)
    }
}

struct BoundedWriter<W> {
    inner: W,
    written: u64,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > MAX_PACKAGE_BYTES.saturating_sub(self.written) {
            return Err(io::Error::other("encrypted backup exceeds its size limit"));
        }
        let written = self.inner.write(bytes)?;
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn invalid(message: &str) -> Error {
    Error::InvalidConfig(message.into())
}

fn transport(message: &str) -> Error {
    Error::Transport(message.into())
}
