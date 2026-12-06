use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use xenkeep_core::{
    Error, Result, SecretValue,
    access::{fqdn, path as secret_path},
    backend::{SecretBackend, VmBackend},
    backup::{
        BackupCapture, BackupPayload, BackupSeal, TransitBackupReference, create_encrypted_backup,
        read_encrypted_backup, retain_backups,
    },
    engine::deployment_identity,
    infra::load_transit_token,
    model::{DeploymentId, InventorySelection},
    ssh,
};
use xenkeep_secrets::{TransitProbe, VaultClient};

const BACKUP_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(serde::Deserialize)]
struct VersionLock {
    format: u32,
    components: BTreeMap<String, LockedComponent>,
}

#[derive(serde::Deserialize)]
struct LockedComponent {
    version: String,
}

fn unix_time() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::Transport("system clock cannot timestamp recovery data".into()))
}
async fn record_backup_success(
    backend: &VaultClient,
    state_path: &xenkeep_core::model::SecretPath,
    file_name: &str,
) -> Result<()> {
    let recording_failed = || {
        Error::AmbiguousOutcome(format!(
            "encrypted backup {file_name} was written, but recording its time failed"
        ))
    };
    let timestamp = unix_time().map_err(|_| recording_failed())?;
    xenkeep_core::access::store(
        backend,
        state_path,
        "last_success",
        SecretValue::new(timestamp.to_string().into_bytes()),
    )
    .await
    .map_err(|_| recording_failed())
}

fn deployment_selection(config: &xenkeep_core::Config) -> InventorySelection {
    InventorySelection {
        pool: config.xo.pool.clone(),
        template: config.xo.template.clone(),
        network: config.xo.network.clone(),
        sr: config.xo.sr.clone(),
    }
}

fn read_only_backend(config: &xenkeep_core::Config) -> Result<VaultClient> {
    let account = super::credential_account(&config.secrets.addr, &config.keycloak.realm)?;
    let token = super::stored_password(&account)?.ok_or_else(|| {
        Error::Forbidden("scoped backend credential is missing from the OS credential store".into())
    })?;
    let ca = xenkeep_core::infra::SshOpenBaoInfrastructure::tls_ca_bundle(config)?;
    VaultClient::new(
        &config.secrets.addr,
        SecretValue::new(token.into_bytes()),
        ca.as_deref(),
        &config.secrets.kv_mount,
        &config.secrets.kv_prefix,
    )
}

pub(super) async fn deployment(
    config: &xenkeep_core::Config,
    read_only: bool,
) -> Result<(xenkeep_xo::Client, DeploymentId)> {
    let xo_token = if read_only {
        let backend = read_only_backend(config)?;
        backend
            .kv_read(&secret_path(config, &config.xo.token_path))
            .await?
            .and_then(|entry| {
                entry
                    .fields
                    .into_iter()
                    .find_map(|(key, value)| (key == "token").then_some(value))
            })
            .ok_or_else(|| {
                Error::Forbidden("migrated XO token is missing from backend KV".into())
            })?
    } else {
        super::xo_token_with_backend(config, false).await?
    };
    let xo = xenkeep_xo::Client::new(
        &config.xo.url,
        xo_token,
        Duration::from_secs(30),
        config.tls.ca_bundle.as_deref(),
    )?;
    let inventory = xo.resolve_inventory(&deployment_selection(config)).await?;
    let identity = deployment_identity(config, &inventory)?;
    Ok((xo, identity))
}

fn transit_reference(config: &xenkeep_core::Config) -> Result<TransitBackupReference> {
    let transit = config.secrets.transit.as_ref().ok_or_else(|| {
        Error::Conflict("independent Transit recovery service is not configured".into())
    })?;
    Ok(TransitBackupReference {
        address: transit.addr.clone(),
        mount: transit.mount.clone(),
        key: transit.key.clone(),
        token_ref: transit.token_ref.clone(),
    })
}

pub(super) fn transit_client(config: &xenkeep_core::Config) -> Result<VaultClient> {
    let transit = config.secrets.transit.as_ref().ok_or_else(|| {
        Error::Conflict("independent Transit recovery service is not configured".into())
    })?;
    let ca = transit
        .ca_bundle
        .as_ref()
        .map(std::fs::read)
        .transpose()
        .map_err(|_| Error::Forbidden("configured Transit CA bundle is unavailable".into()))?;
    VaultClient::new(
        &transit.addr,
        load_transit_token(&transit.token_ref)?,
        ca.as_deref(),
        &config.secrets.kv_mount,
        &config.secrets.kv_prefix,
    )
}

async fn verify_transit(
    config: &xenkeep_core::Config,
    primary_cluster_id: &str,
) -> Result<(TransitProbe, TransitBackupReference)> {
    let reference = transit_reference(config)?;
    let probe = transit_client(config)?
        .verify_transit(&reference.mount, &reference.key, primary_cluster_id)
        .await?;
    Ok((probe, reference))
}

async fn cluster_state(client: &VaultClient) -> Result<(String, BackupSeal)> {
    let seal = client.seal_migration_status().await?;
    if !seal.initialized || seal.sealed {
        return Err(Error::Sealed(
            "recovery requires an initialized, unsealed OpenBao cluster".into(),
        ));
    }
    let cluster_id = client.cluster_id().await?;
    if seal
        .cluster_id
        .as_deref()
        .is_some_and(|observed| observed != cluster_id)
    {
        return Err(Error::Conflict(
            "OpenBao health and seal status report different cluster identities".into(),
        ));
    }
    let seal_type = match seal.seal_type.as_str() {
        "shamir" => BackupSeal::Shamir,
        "transit" => BackupSeal::Transit,
        _ => {
            return Err(Error::UnsupportedCapability(
                "unsupported OpenBao seal type for recovery".into(),
            ));
        }
    };
    client.raft_status().await?.require_quorum()?;
    Ok((cluster_id, seal_type))
}

fn backup_versions() -> Result<BTreeMap<String, String>> {
    let lock: VersionLock = serde_yaml::from_str(include_str!("../../../versions.lock.yaml"))
        .map_err(|_| Error::InvalidConfig("invalid checked-in component version lock".into()))?;
    if lock.format != 1 {
        return Err(Error::UnsupportedCapability(
            "unsupported component version lock format".into(),
        ));
    }
    Ok(lock
        .components
        .into_iter()
        .map(|(name, component)| (name, component.version))
        .collect())
}

fn require_matching_transit(
    manifest: Option<&TransitBackupReference>,
    configured: &TransitBackupReference,
) -> Result<()> {
    if manifest != Some(configured) {
        return Err(Error::Conflict(
            "restore target Transit reference does not match the encrypted backup".into(),
        ));
    }
    Ok(())
}

pub(super) async fn backup(
    config: &xenkeep_core::Config,
    dry_run: bool,
    confirm_quiescent: bool,
) -> Result<()> {
    if !confirm_quiescent {
        return Err(Error::Forbidden("backup requires --confirm-quiescent after externally stopping identity and credential mutations".into()));
    }
    let directory = config
        .backup
        .directory
        .as_deref()
        .ok_or_else(|| Error::InvalidConfig("backup.directory is required".into()))?;
    if config.backup.recipients.is_empty() {
        return Err(Error::InvalidConfig(
            "backup.recipients must contain explicit age recipients".into(),
        ));
    }
    let backend = if dry_run {
        read_only_backend(config)?
    } else {
        super::secrets_client(config, true, false).await?
    };
    let (cluster_id, seal_type) = cluster_state(&backend).await?;
    let (_xo, source_deployment) = deployment(config, dry_run).await?;
    let keycloak_address = config.keycloak.address.ok_or_else(|| {
        Error::InvalidConfig("keycloak.address is required for paired PostgreSQL backup".into())
    })?;
    if dry_run {
        if seal_type == BackupSeal::Transit {
            transit_reference(config)?;
        }
        let transit_note = if seal_type == BackupSeal::Transit {
            "Transit round-trip deferred"
        } else {
            "Shamir seal; no Transit dependency"
        };
        println!(
            "read-only recovery preflight passed for cluster {} and XO identity {}; {}; no snapshot, dump, or file written",
            cluster_id, source_deployment.0, transit_note
        );
        return Ok(());
    }
    let (transit_note, transit_reference) = match seal_type {
        BackupSeal::Transit => {
            let (probe, reference) = verify_transit(config, &cluster_id).await?;
            (
                format!("Transit cluster {} verified", probe.cluster_id),
                Some(reference),
            )
        }
        BackupSeal::Shamir => ("Shamir seal; no Transit dependency".to_owned(), None),
    };
    let db_password = backend
        .kv_read(&secret_path(config, "keycloak/db"))
        .await?
        .and_then(|entry| {
            entry
                .fields
                .into_iter()
                .find_map(|(key, value)| (key == "password").then_some(value))
        })
        .ok_or_else(|| {
            Error::Forbidden("Keycloak database password is absent from backend KV".into())
        })?;
    let (backend_config, tls_material) =
        xenkeep_core::infra::SshOpenBaoInfrastructure::backup_material(config)?;
    let backend = backend.with_timeout(BACKUP_TIMEOUT)?;
    let raft_snapshot = backend.snapshot().await?;
    let raft_snapshot_unix = unix_time()?;
    let management = &config.management;
    let host_alias = fqdn(config, &config.keycloak.host);
    let postgres_globals =
        ssh::postgresql_backup_globals_request(management, keycloak_address, &host_alias).await?;
    let postgres_dump =
        ssh::postgresql_backup_db_request(management, keycloak_address, &host_alias).await?;
    let postgres_dump_unix = unix_time()?;
    let manifest = create_encrypted_backup(
        directory,
        &config.backup.recipients,
        &source_deployment.0,
        &cluster_id,
        transit_reference,
        BackupCapture {
            raft_snapshot_unix,
            postgres_dump_unix,
            seal_type,
        },
        BackupPayload {
            raft_snapshot,
            backend_config,
            tls_material,
            postgres_dump: SecretValue::new(postgres_dump),
            postgres_globals: SecretValue::new(postgres_globals),
            versions_lock: SecretValue::new(include_bytes!("../../../versions.lock.yaml").to_vec()),
            postgres_keycloak_password: db_password,
        },
    )?;
    let file_name = manifest.file_name()?;
    let pruned = retain_backups(
        directory,
        &source_deployment.0,
        config.backup.retain_count,
        &file_name,
    )
    .map_err(|_| {
        Error::AmbiguousOutcome(format!(
            "encrypted backup {file_name} was written, but retention failed; preserve the artifact"
        ))
    })?;
    let state_path = xenkeep_core::access::path(config, "state/backup");
    record_backup_success(&backend, &state_path, &file_name).await?;
    println!(
        "encrypted paired backup written: {file_name}; removed {pruned} expired package(s) under the {}-package retention policy; {}",
        config.backup.retain_count, transit_note
    );
    Ok(())
}

fn validate_restore_versions(
    manifest: &xenkeep_core::backup::BackupManifest,
    payload: &BackupPayload,
) -> Result<()> {
    let current = backup_versions()?;
    if manifest.component_versions != current {
        return Err(Error::Conflict(
            "backup component versions do not match the exact local restore lock".into(),
        ));
    }
    if payload.versions_lock.expose_at_transport_boundary()
        != include_bytes!("../../../versions.lock.yaml")
    {
        return Err(Error::Conflict(
            "backup version lock differs from the checked-in restore lock".into(),
        ));
    }
    Ok(())
}

pub(super) async fn restore(
    config: &xenkeep_core::Config,
    package: &Path,
    target_deployment: &str,
    confirm_empty_target: bool,
    age_identity: SecretValue,
    dry_run: bool,
) -> Result<()> {
    if !confirm_empty_target || target_deployment.is_empty() {
        return Err(Error::Forbidden(
            "restore requires --confirm-empty-target and an explicit target deployment identity"
                .into(),
        ));
    }
    let identity = std::str::from_utf8(age_identity.expose_at_transport_boundary())
        .map_err(|_| Error::InvalidConfig("age identity must be UTF-8".into()))?;
    let (manifest, payload) = read_encrypted_backup(package, identity)?;
    validate_restore_versions(&manifest, &payload)?;
    let (xo, actual_target) = deployment(config, dry_run).await?;
    if target_deployment != actual_target.0 || target_deployment == manifest.source_deployment {
        return Err(Error::Conflict("restore target identity must match this configured deployment and differ from the backup source".into()));
    }
    let backend = if dry_run {
        read_only_backend(config)?
    } else {
        super::secrets_client(config, true, false).await?
    };
    let (target_cluster_id, target_seal) = cluster_state(&backend).await?;
    if target_cluster_id == manifest.source_cluster_id || target_seal != manifest.capture.seal_type
    {
        return Err(Error::Conflict(
            "restore requires a distinct target cluster with a matching seal type".into(),
        ));
    }
    let transit_cluster = if manifest.capture.seal_type == BackupSeal::Transit {
        let configured_transit = transit_reference(config)?;
        require_matching_transit(manifest.transit.as_ref(), &configured_transit)?;
        if dry_run {
            "unprobed (dry-run)".to_owned()
        } else {
            let (probe, verified_reference) = verify_transit(config, &target_cluster_id).await?;
            require_matching_transit(manifest.transit.as_ref(), &verified_reference)?;
            probe.cluster_id
        }
    } else {
        "not used (Shamir)".to_owned()
    };
    let owned = xo.list_owned(&actual_target).await?;
    if !owned.is_empty() {
        return Err(Error::Conflict("restore target contains owned VMs".into()));
    }
    let keycloak_address = config.keycloak.address.ok_or_else(|| {
        Error::InvalidConfig("keycloak.address is required for paired PostgreSQL restore".into())
    })?;
    let host_alias = fqdn(config, &config.keycloak.host);
    ssh::postgresql_check_empty_request(&config.management, keycloak_address, &host_alias).await?;
    if dry_run {
        println!(
            "read-only restore preflight passed for target {} (cluster {}, Transit {}); no target changed",
            actual_target.0, target_cluster_id, transit_cluster
        );
        return Ok(());
    }

    backend.with_timeout(BACKUP_TIMEOUT)?.restore_snapshot(&payload.raft_snapshot).await
        .map_err(|_| Error::AmbiguousOutcome("OpenBao snapshot restore outcome is uncertain; preserve the encrypted package and inspect the target before retry".into()))?;
    if ssh::postgresql_restore_request(
        &config.management,
        keycloak_address,
        &host_alias,
        payload
            .postgres_keycloak_password
            .expose_at_transport_boundary(),
        payload.postgres_globals.expose_at_transport_boundary(),
        payload.postgres_dump.expose_at_transport_boundary(),
    )
    .await
    .is_err()
    {
        return Err(Error::AmbiguousOutcome("OpenBao snapshot was restored but Keycloak PostgreSQL restoration failed; preserve the package and repair the target before retry".into()));
    }
    println!(
        "paired OpenBao snapshot and Keycloak PostgreSQL data restored to {}; verify discovery, OIDC login, KV reads, SSH signing, machine enrollment, and a workload operation before declaring the recovery drill complete",
        actual_target.0
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn backup_timestamp_write_failure_is_ambiguous_after_artifact_creation() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });
        let backend = VaultClient::new_with_timeout(
            &format!("https://{address}"),
            SecretValue::new(b"token".to_vec()),
            None,
            "secret",
            "xenkeep",
            Duration::from_secs(1),
        )
        .unwrap();
        let state_path = xenkeep_core::model::SecretPath {
            mount: "secret".into(),
            path: "xenkeep/state/backup".into(),
        };
        let result = record_backup_success(&backend, &state_path, "snapshot.age").await;
        server.await.unwrap();
        assert!(matches!(
            result,
            Err(Error::AmbiguousOutcome(message))
                if message == "encrypted backup snapshot.age was written, but recording its time failed"
        ));
    }
}
