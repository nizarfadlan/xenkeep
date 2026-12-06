use std::{fs, io::Write, path::Path};

use age::secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use xenkeep_core::{
    Error, SecretValue,
    backup::{
        BackupCapture, BackupManifest, BackupPayload, BackupSeal, TransitBackupReference,
        create_encrypted_backup, read_encrypted_backup, retain_backups,
    },
};

const SOURCE: &str = "disposable-source-deployment";
const SOURCE_CLUSTER: &str = "source-cluster-id";
const NAMES: [&str; 7] = [
    "raft.snap",
    "backend-config",
    "tls-material",
    "keycloak.dump",
    "postgres-globals.sql",
    "versions.lock.yaml",
    "postgres-keycloak-password",
];
const VALUES: [&[u8]; 7] = [
    b"raft-snapshot-with-test-kv-and-machine-identity",
    b"backend-server-config-and-test-secret-version-timestamps",
    b"tls-test-private-key-and-certificate-bundle",
    b"PGDMP\x01custom-dump-with-keycloak-test-user-and-credentials",
    b"CREATE ROLE keycloak; -- test-global-role-attributes",
    b"format: 2\nstatus: resolved\nplatforms: [linux-amd64, linux-arm64]\ncomponents:\n  openbao:\n    version: '2.7.3'\n  keycloak:\n    version: '26.8.2'\n  postgresql:\n    version: '18.7'\n",
    b"Keycloak_test_password_0123456789-AB",
];

fn payload() -> BackupPayload {
    BackupPayload {
        raft_snapshot: SecretValue::new(VALUES[0].to_vec()),
        backend_config: SecretValue::new(VALUES[1].to_vec()),
        tls_material: SecretValue::new(VALUES[2].to_vec()),
        postgres_dump: SecretValue::new(VALUES[3].to_vec()),
        postgres_globals: SecretValue::new(VALUES[4].to_vec()),
        versions_lock: SecretValue::new(VALUES[5].to_vec()),
        postgres_keycloak_password: SecretValue::new(VALUES[6].to_vec()),
    }
}

fn transit() -> TransitBackupReference {
    TransitBackupReference {
        address: "https://independent-seal.test:8200".into(),
        mount: "transit".into(),
        key: "primary-unseal".into(),
        token_ref: "keyring:independent-seal-token".into(),
    }
}

fn capture() -> BackupCapture {
    BackupCapture {
        raft_snapshot_unix: 1_700_000_000,
        postgres_dump_unix: 1_700_000_017,
        seal_type: BackupSeal::Transit,
    }
}

fn private_tempdir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    directory
}

fn create(directory: &Path, identity: &age::x25519::Identity) -> BackupManifest {
    create_encrypted_backup(
        directory,
        &[identity.to_public().to_string()],
        SOURCE,
        SOURCE_CLUSTER,
        Some(transit()),
        capture(),
        payload(),
    )
    .unwrap()
}

fn members() -> Vec<(String, Vec<u8>)> {
    NAMES
        .into_iter()
        .zip(VALUES)
        .map(|(name, value)| (name.into(), value.to_vec()))
        .collect()
}

fn archive(manifest: &BackupManifest, members: &[(String, Vec<u8>)]) -> Vec<u8> {
    archive_with_manifest(serde_json::to_vec(manifest).unwrap(), members)
}

fn archive_with_manifest(manifest: Vec<u8>, members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (name, value) in std::iter::once(("manifest.json", manifest)).chain(
        members
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.clone())),
    ) {
        let mut header = tar::Header::new_ustar();
        header.set_size(value.len() as u64);
        header.set_mode(0o600);
        archive
            .append_data(&mut header, name, value.as_slice())
            .unwrap();
    }
    archive.into_inner().unwrap()
}

fn encrypted(path: &Path, identity: &age::x25519::Identity, bytes: &[u8]) {
    let recipient = identity.to_public();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .unwrap();
    let mut writer = encryptor.wrap_output(Vec::new()).unwrap();
    writer.write_all(bytes).unwrap();
    fs::write(path, writer.finish().unwrap()).unwrap();
}

fn secret_bytes(payload: &BackupPayload) -> [&[u8]; 7] {
    [
        payload.raft_snapshot.expose_at_transport_boundary(),
        payload.backend_config.expose_at_transport_boundary(),
        payload.tls_material.expose_at_transport_boundary(),
        payload.postgres_dump.expose_at_transport_boundary(),
        payload.postgres_globals.expose_at_transport_boundary(),
        payload.versions_lock.expose_at_transport_boundary(),
        payload
            .postgres_keycloak_password
            .expose_at_transport_boundary(),
    ]
}

#[test]
fn paired_backup_encrypts_every_component_and_round_trips_exact_values() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let manifest = create(directory.path(), &identity);
    assert_eq!(manifest.capture, capture());
    let path = directory.path().join(manifest.file_name().unwrap());
    let ciphertext = fs::read(&path).unwrap();
    assert!(ciphertext.starts_with(b"age-encryption.org/v1\n"));
    for value in VALUES.into_iter().chain([
        SOURCE.as_bytes(),
        SOURCE_CLUSTER.as_bytes(),
        transit().address.as_bytes(),
    ]) {
        assert!(
            !ciphertext
                .windows(value.len())
                .any(|window| window == value)
        );
    }
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    let private_identity = identity.to_string();
    let (restored_manifest, restored_payload) =
        read_encrypted_backup(&path, private_identity.expose_secret()).unwrap();
    assert_eq!(restored_manifest, manifest);
    assert_eq!(restored_manifest.transit, Some(transit()));
    assert_eq!(secret_bytes(&restored_payload), VALUES);
    assert!(!format!("{restored_payload:?}").contains("test-private-key"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn explicit_multiple_recipients_can_each_recover_the_pair() {
    let directory = private_tempdir();
    let identities = [
        age::x25519::Identity::generate(),
        age::x25519::Identity::generate(),
    ];
    let recipients = identities
        .iter()
        .map(|identity| identity.to_public().to_string())
        .collect::<Vec<_>>();
    let manifest = create_encrypted_backup(
        directory.path(),
        &recipients,
        SOURCE,
        SOURCE_CLUSTER,
        Some(transit()),
        capture(),
        payload(),
    )
    .unwrap();
    for identity in identities {
        let key = identity.to_string();
        let (_, recovered) = read_encrypted_backup(
            &directory.path().join(manifest.file_name().unwrap()),
            key.expose_secret(),
        )
        .unwrap();
        assert_eq!(secret_bytes(&recovered), VALUES);
    }
}

#[test]
fn wrong_identity_corruption_and_ciphertext_truncation_are_rejected_without_leaks() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let manifest = create(directory.path(), &identity);
    let path = directory.path().join(manifest.file_name().unwrap());
    let key = identity.to_string();
    let wrong_key = age::x25519::Identity::generate().to_string();
    let error = read_encrypted_backup(&path, wrong_key.expose_secret()).unwrap_err();
    assert!(!format!("{error:?}").contains(wrong_key.expose_secret()));
    let original = fs::read(&path).unwrap();
    for length in [0, 10, original.len() / 2, original.len() - 1] {
        fs::write(&path, &original[..length]).unwrap();
        assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    }
    for position in [original.len() / 2, original.len() - 1] {
        let mut corrupt = original.clone();
        corrupt[position] ^= 1;
        fs::write(&path, corrupt).unwrap();
        assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    }
    let invalid_identity = "AGE-SECRET-KEY-sensitive-invalid-input";
    let error = read_encrypted_backup(&path, invalid_identity).unwrap_err();
    assert!(!error.to_string().contains(invalid_identity));
}

#[test]
fn authenticated_archives_with_missing_empty_duplicate_or_changed_components_fail() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let manifest = create(directory.path(), &identity);
    let path = directory.path().join("invalid.age");
    let key = identity.to_string();
    for index in 0..NAMES.len() {
        let mut missing = members();
        missing.remove(index);
        encrypted(&path, &identity, &archive(&manifest, &missing));
        assert!(
            read_encrypted_backup(&path, key.expose_secret()).is_err(),
            "missing component {index}"
        );
        let mut empty = members();
        empty[index].1.clear();
        encrypted(&path, &identity, &archive(&manifest, &empty));
        assert!(
            read_encrypted_backup(&path, key.expose_secret()).is_err(),
            "empty component {index}"
        );
        let mut changed = members();
        changed[index].1[0] ^= 1;
        encrypted(&path, &identity, &archive(&manifest, &changed));
        assert!(
            read_encrypted_backup(&path, key.expose_secret()).is_err(),
            "digest mismatch {index}"
        );
    }
    let mut duplicate = members();
    duplicate.push(duplicate[0].clone());
    encrypted(&path, &identity, &archive(&manifest, &duplicate));
    assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
}

#[test]
fn manifest_format_versions_digests_and_transit_reference_are_strictly_checked() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let manifest = create(directory.path(), &identity);
    let path = directory.path().join("invalid.age");
    let key = identity.to_string();
    let mut cases = Vec::new();
    let mut changed = manifest.clone();
    changed.format_version = 3;
    cases.push(changed);
    let mut changed = manifest.clone();
    changed.sha256.remove("postgres-globals.sql");
    cases.push(changed);
    let mut changed = manifest.clone();
    changed
        .component_versions
        .insert("keycloak".into(), "26.9.0".into());
    cases.push(changed);
    let mut changed = manifest.clone();
    changed
        .component_versions
        .insert("openbao".into(), "2.x".into());
    cases.push(changed);
    let mut changed = manifest.clone();
    changed.component_versions.remove("postgresql");
    cases.push(changed);
    let mut changed = manifest.clone();
    changed.source_cluster_id.clear();
    cases.push(changed);
    let mut changed = manifest.clone();
    changed.transit.as_mut().unwrap().key.clear();
    cases.push(changed);
    let mut changed = manifest.clone();
    changed.transit.as_mut().unwrap().address = "https://token:secret@seal.test".into();
    cases.push(changed);
    for changed in cases {
        encrypted(&path, &identity, &archive(&changed, &members()));
        assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    }
    let mut legacy = manifest.clone();
    legacy.format_version = 1;
    encrypted(&path, &identity, &archive(&legacy, &members()));
    assert!(read_encrypted_backup(&path, key.expose_secret()).is_ok());
    let mut transit_missing = manifest.clone();
    transit_missing.transit = None;
    encrypted(&path, &identity, &archive(&transit_missing, &members()));
    let error = read_encrypted_backup(&path, key.expose_secret()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("backup Transit reference does not match its seal type")
    );
    let mut files = members();
    files[5].1 = b"format: 2\nstatus: resolved\nplatforms: [linux-amd64, linux-arm64]\ncomponents:\n  openbao:\n    version: '2.x'\n".to_vec();
    let mut changed = manifest;
    changed
        .sha256
        .insert(NAMES[5].into(), hex::encode(Sha256::digest(&files[5].1)));
    encrypted(&path, &identity, &archive(&changed, &files));
    assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
}

#[test]
fn capture_times_and_both_seal_types_round_trip_and_change_manifest_identity() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let key = identity.to_string();
    let mut filenames = Vec::new();
    for seal_type in [BackupSeal::Shamir, BackupSeal::Transit] {
        let capture = BackupCapture {
            seal_type,
            ..capture()
        };
        let manifest = create_encrypted_backup(
            directory.path(),
            &[identity.to_public().to_string()],
            SOURCE,
            SOURCE_CLUSTER,
            if seal_type == BackupSeal::Transit {
                Some(transit())
            } else {
                None
            },
            capture,
            payload(),
        )
        .unwrap();
        let filename = manifest.file_name().unwrap();
        assert_eq!(manifest.transit.is_some(), seal_type == BackupSeal::Transit);
        let (restored, _) =
            read_encrypted_backup(&directory.path().join(&filename), key.expose_secret()).unwrap();
        assert_eq!(restored.capture, capture);
        let mut changed_time = manifest.clone();
        changed_time.capture.raft_snapshot_unix += 1;
        assert_ne!(changed_time.file_name().unwrap(), filename);
        changed_time = manifest.clone();
        changed_time.capture.postgres_dump_unix += 1;
        assert_ne!(changed_time.file_name().unwrap(), filename);
        let mut changed_seal = manifest;
        changed_seal.capture.seal_type = match seal_type {
            BackupSeal::Shamir => BackupSeal::Transit,
            BackupSeal::Transit => BackupSeal::Shamir,
        };
        changed_seal.transit = if changed_seal.capture.seal_type == BackupSeal::Transit {
            Some(transit())
        } else {
            None
        };
        assert_ne!(changed_seal.file_name().unwrap(), filename);
        filenames.push(filename);
    }
    assert_ne!(filenames[0], filenames[1]);
}

#[test]
fn missing_unknown_or_zero_capture_metadata_is_rejected() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let manifest = create(directory.path(), &identity);
    let key = identity.to_string();
    let path = directory.path().join("invalid-capture.age");
    let mut invalid = Vec::new();
    for field in ["raft_snapshot_unix", "postgres_dump_unix"] {
        let mut value = serde_json::to_value(&manifest).unwrap();
        value["capture"][field] = serde_json::json!(0);
        invalid.push(value);
    }
    for seal in ["transit", "ShAmIr", "unknown"] {
        let mut value = serde_json::to_value(&manifest).unwrap();
        value["capture"]["seal_type"] = serde_json::json!(seal);
        invalid.push(value);
    }
    for field in ["raft_snapshot_unix", "postgres_dump_unix", "seal_type"] {
        let mut value = serde_json::to_value(&manifest).unwrap();
        value["capture"].as_object_mut().unwrap().remove(field);
        invalid.push(value);
    }
    let mut missing_capture = serde_json::to_value(&manifest).unwrap();
    missing_capture.as_object_mut().unwrap().remove("capture");
    invalid.push(missing_capture);
    for value in invalid {
        let archive = archive_with_manifest(serde_json::to_vec(&value).unwrap(), &members());
        encrypted(&path, &identity, &archive);
        assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    }
    let empty_directory = private_tempdir();
    for invalid_capture in [
        BackupCapture {
            raft_snapshot_unix: 0,
            ..capture()
        },
        BackupCapture {
            postgres_dump_unix: 0,
            ..capture()
        },
    ] {
        assert!(
            create_encrypted_backup(
                empty_directory.path(),
                &[identity.to_public().to_string()],
                SOURCE,
                SOURCE_CLUSTER,
                Some(transit()),
                invalid_capture,
                payload()
            )
            .is_err()
        );
    }
    assert!(
        fs::read_dir(empty_directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn authenticated_but_truncated_or_extended_tar_is_not_accepted() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let manifest = create(directory.path(), &identity);
    let path = directory.path().join("invalid.age");
    let key = identity.to_string();
    let original = archive(&manifest, &members());
    for removed in [1, 512, 1024] {
        encrypted(&path, &identity, &original[..original.len() - removed]);
        assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    }
    for suffix in [vec![0; 1025], b"untrusted trailing bytes".to_vec()] {
        let mut extended = original.clone();
        extended.extend(suffix);
        encrypted(&path, &identity, &extended);
        assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    }
}

#[test]
fn failed_or_duplicate_creation_never_overwrites_existing_artifacts() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let manifest = create(directory.path(), &identity);
    let path = directory.path().join(manifest.file_name().unwrap());
    let original = fs::read(&path).unwrap();
    match create_encrypted_backup(
        directory.path(),
        &[identity.to_public().to_string()],
        SOURCE,
        SOURCE_CLUSTER,
        Some(transit()),
        capture(),
        payload(),
    ) {
        Err(Error::Conflict(_)) => {}
        Ok(next) => assert_ne!(next.file_name().unwrap(), manifest.file_name().unwrap()),
        other => panic!("unexpected repeat-create result: {other:?}"),
    }
    assert_eq!(fs::read(&path).unwrap(), original);
    for index in 0..NAMES.len() {
        let mut incomplete = payload();
        let fields = [
            &mut incomplete.raft_snapshot,
            &mut incomplete.backend_config,
            &mut incomplete.tls_material,
            &mut incomplete.postgres_dump,
            &mut incomplete.postgres_globals,
            &mut incomplete.versions_lock,
            &mut incomplete.postgres_keycloak_password,
        ];
        *fields.into_iter().nth(index).unwrap() = SecretValue::new(Vec::new());
        assert!(
            create_encrypted_backup(
                directory.path(),
                &[identity.to_public().to_string()],
                SOURCE,
                SOURCE_CLUSTER,
                Some(transit()),
                capture(),
                incomplete
            )
            .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), original);
    }
    assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".xenkeep-encrypted-")
    }));
}

#[test]
fn input_limits_and_missing_recipients_fail_before_output_is_created() {
    let directory = private_tempdir();
    assert!(
        create_encrypted_backup(
            directory.path(),
            &[],
            SOURCE,
            SOURCE_CLUSTER,
            Some(transit()),
            capture(),
            payload()
        )
        .is_err()
    );
    assert!(
        create_encrypted_backup(
            directory.path(),
            &["sensitive-not-an-age-recipient".into()],
            SOURCE,
            SOURCE_CLUSTER,
            Some(transit()),
            capture(),
            payload()
        )
        .is_err()
    );
    let identity = age::x25519::Identity::generate();
    let key = identity.to_string();
    let path = directory.path().join("oversized.age");
    fs::File::create(&path)
        .unwrap()
        .set_len(600 * 1024 * 1024)
        .unwrap();
    assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    fs::write(&path, vec![b'a'; 65537]).unwrap();
    assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    let mut oversized = payload();
    oversized.backend_config = SecretValue::new(vec![b'x'; 4 * 1024 * 1024 + 1]);
    assert!(
        create_encrypted_backup(
            directory.path(),
            &[identity.to_public().to_string()],
            SOURCE,
            SOURCE_CLUSTER,
            Some(transit()),
            capture(),
            oversized
        )
        .is_err()
    );
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn retention_keeps_newest_canonical_source_names_and_preserves_everything_else() {
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let seed_directory = private_tempdir();
    let mut paths = Vec::new();
    let mut manifest = create(seed_directory.path(), &identity);
    for (index, timestamp) in [1, 2, 2].into_iter().enumerate() {
        manifest.created_at_unix = timestamp;
        manifest.source_cluster_id = format!("cluster-{index}");
        let path = directory.path().join(manifest.file_name().unwrap());
        encrypted(&path, &identity, &archive(&manifest, &members()));
        paths.push(path);
    }
    manifest.source_deployment = "other-deployment".into();
    let foreign = directory.path().join(manifest.file_name().unwrap());
    encrypted(&foreign, &identity, &archive(&manifest, &members()));
    let unrelated = directory.path().join("operator-recovery.age");
    fs::write(&unrelated, b"unrelated protected artifact").unwrap();
    let temporary = directory.path().join(".xenkeep-encrypted-interrupted");
    fs::write(&temporary, b"incomplete encrypted output").unwrap();
    let newest = paths[2].file_name().unwrap().to_str().unwrap();
    assert!(retain_backups(directory.path(), SOURCE, 0, newest).is_err());
    assert!(paths.iter().all(|path| path.exists()));
    assert_eq!(
        retain_backups(directory.path(), SOURCE, 2, newest).unwrap(),
        1
    );
    assert!(!paths[0].exists());
    assert!(paths[1].exists() && paths[2].exists());
    assert_eq!(
        fs::read(unrelated).unwrap(),
        b"unrelated protected artifact"
    );
    assert!(foreign.exists() && temporary.exists());
}

#[cfg(unix)]
#[test]
fn retention_does_not_follow_symlinks_or_prune_their_targets() {
    use std::os::unix::fs::symlink;
    let directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let mut manifest = create(directory.path(), &identity);
    let original = directory.path().join(manifest.file_name().unwrap());
    manifest.created_at_unix = 1;
    let link = directory.path().join(manifest.file_name().unwrap());
    symlink(&original, &link).unwrap();
    let newest = original.file_name().unwrap().to_str().unwrap();
    assert_eq!(
        retain_backups(directory.path(), SOURCE, 1, newest).unwrap(),
        0
    );
    assert!(original.exists());
    assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
}

#[test]
fn paired_database_password_bounds_round_trip_and_reject_unsafe_bytes() {
    let directory = private_tempdir();
    let invalid_directory = private_tempdir();
    let identity = age::x25519::Identity::generate();
    let key = identity.to_string();
    let recipients = [identity.to_public().to_string()];
    for length in [32, 256] {
        let password = vec![b'A'; length];
        let mut value = payload();
        value.postgres_keycloak_password = SecretValue::new(password.clone());
        let manifest = create_encrypted_backup(
            directory.path(),
            &recipients,
            SOURCE,
            SOURCE_CLUSTER,
            Some(transit()),
            capture(),
            value,
        )
        .unwrap();
        let (_, restored) = read_encrypted_backup(
            &directory.path().join(manifest.file_name().unwrap()),
            key.expose_secret(),
        )
        .unwrap();
        assert_eq!(
            restored
                .postgres_keycloak_password
                .expose_at_transport_boundary(),
            password
        );
    }
    let manifest = create(directory.path(), &identity);
    let path = directory.path().join("invalid-password.age");
    let mut invalid_passwords = vec![vec![b'A'; 31], vec![b'A'; 257]];
    for unsafe_byte in [b'+', b'/', b'=', b' ', b'\n', b'\'', 0, 255] {
        let mut password = vec![b'A'; 32];
        password[16] = unsafe_byte;
        invalid_passwords.push(password);
    }
    for password in invalid_passwords {
        let mut value = payload();
        value.postgres_keycloak_password = SecretValue::new(password.clone());
        let error = create_encrypted_backup(
            invalid_directory.path(),
            &recipients,
            SOURCE,
            SOURCE_CLUSTER,
            Some(transit()),
            capture(),
            value,
        )
        .unwrap_err();
        assert!(!error.to_string().contains("AAAAAAAAAAAAAAAA"));
        let mut files = members();
        files[6].1 = password;
        let mut changed = manifest.clone();
        changed
            .sha256
            .insert(NAMES[6].into(), hex::encode(Sha256::digest(&files[6].1)));
        encrypted(&path, &identity, &archive(&changed, &files));
        assert!(read_encrypted_backup(&path, key.expose_secret()).is_err());
    }
    assert!(
        fs::read_dir(invalid_directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}
