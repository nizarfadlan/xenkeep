//! Human authorization is derived only from current realm membership, never a caller-supplied JWT.
use crate::{
    backend::{DashboardBackend, IdentityBackend, SecretBackend, VmBackend},
    *,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const HUMAN_TTL: Duration = Duration::from_secs(8 * 3600);
pub const GROUP_POLICIES: [(&str, &str); 3] = [
    ("infra-admins", "infra-admin"),
    ("infra-operators", "infra-operator"),
    ("infra-viewers", "infra-viewer"),
];

pub fn path(config: &Config, suffix: &str) -> SecretPath {
    let suffix = suffix.trim_matches('/');
    let suffix = suffix
        .strip_prefix(&format!("{}/", config.secrets.kv_mount))
        .unwrap_or(suffix);
    let prefix = &config.secrets.kv_prefix;
    let path = if suffix == prefix || suffix.starts_with(&format!("{prefix}/")) {
        suffix.to_owned()
    } else {
        format!("{prefix}/{suffix}")
    };
    SecretPath {
        mount: config.secrets.kv_mount.clone(),
        path,
    }
}

pub fn fqdn(config: &Config, host: &str) -> String {
    if host.contains('.') {
        host.to_owned()
    } else {
        format!("{host}.{}", config.dns.zone)
    }
}
pub fn keycloak_fqdn(config: &Config) -> String {
    let host = if config.keycloak.public_host.is_empty() {
        &config.keycloak.host
    } else {
        &config.keycloak.public_host
    };
    fqdn(config, host)
}

pub fn grafana_fqdn(config: &Config) -> String {
    let host = if config.observability.public_host.is_empty() {
        &config.observability.host
    } else {
        &config.observability.public_host
    };
    fqdn(config, host)
}

pub fn issuer(config: &Config) -> String {
    format!(
        "https://{}/realms/{}",
        keycloak_fqdn(config),
        config.keycloak.realm
    )
}

pub fn clients(config: &Config) -> Result<Vec<IdentityClient>> {
    let bao = url::Url::parse(&config.secrets.addr)
        .map_err(|_| Error::InvalidConfig("invalid backend URL".into()))?;
    let bao_origin = bao.origin().ascii_serialization();
    let mut xo = url::Url::parse(&config.xo.url)
        .map_err(|_| Error::InvalidConfig("invalid XO URL".into()))?;
    if xo.scheme() == "wss" {
        let _ = xo.set_scheme("https");
    }
    let callbacks = [
        (
            "openbao",
            vec![
                format!("{bao_origin}/ui/vault/auth/oidc/oidc/callback"),
                "http://localhost:8250/oidc/callback".into(),
            ],
        ),
        (
            "xen-orchestra",
            vec![format!(
                "{}/signin/oidc/callback",
                xo.origin().ascii_serialization()
            )],
        ),
        (
            "grafana",
            vec![format!(
                "https://{}/login/generic_oauth",
                grafana_fqdn(config)
            )],
        ),
        (
            "xenkeep",
            vec!["http://127.0.0.1:8400/oidc/callback".into()],
        ),
        ("xenkeep-provisioner", Vec::new()),
    ];
    Ok(callbacks
        .into_iter()
        .map(|(id, redirect_uris)| IdentityClient {
            client_id: id.into(),
            confidential: id != "xenkeep",
            redirect_uris,
            pkce_s256: id == "xenkeep",
            service_account: id == "xenkeep-provisioner",
            secret_path: (id != "xenkeep").then(|| path(config, &format!("keycloak/clients/{id}"))),
        })
        .collect())
}

/// CAS plus read-back is required before remote mutation can depend on a credential.
pub async fn store<S: SecretBackend>(
    secrets: &S,
    path: &SecretPath,
    key: &str,
    value: SecretValue,
) -> Result<()> {
    store_fields(secrets, path, &BTreeMap::from([(key.to_owned(), value)])).await
}

async fn store_fields<S: SecretBackend>(
    secrets: &S,
    path: &SecretPath,
    fields: &BTreeMap<String, SecretValue>,
) -> Result<()> {
    let current = secrets.kv_read(path).await?;
    let version = current.as_ref().map_or(0, |entry| entry.version);
    let written = secrets.kv_patch(path, version, fields).await?;
    let read = secrets
        .kv_read(path)
        .await?
        .ok_or_else(|| Error::AmbiguousOutcome("credential read-back missing".into()))?;
    if read.version != written
        || fields.iter().any(|(key, value)| {
            read.fields
                .get(key)
                .map(SecretValue::expose_at_transport_boundary)
                != Some(value.expose_at_transport_boundary())
        })
    {
        return Err(Error::AmbiguousOutcome(
            "credential read-back differs; remote mutation stopped".into(),
        ));
    }
    Ok(())
}

pub async fn credential<S: SecretBackend>(
    secrets: &S,
    path: &SecretPath,
    key: &str,
) -> Result<Option<SecretValue>> {
    Ok(secrets
        .kv_read(path)
        .await?
        .and_then(|mut entry| entry.fields.remove(key)))
}

pub fn random_secret() -> Result<SecretValue> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Transport("OS randomness unavailable".into()))?;
    Ok(SecretValue::new(
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes(),
    ))
}

pub async fn ensure_secret<S: SecretBackend>(
    secrets: &S,
    path: &SecretPath,
    key: &str,
) -> Result<SecretValue> {
    if let Some(value) = credential(secrets, path, key).await? {
        return Ok(value);
    }
    store(secrets, path, key, random_secret()?).await?;
    credential(secrets, path, key)
        .await?
        .ok_or_else(|| Error::AmbiguousOutcome("stored credential missing".into()))
}

pub async fn user<S: SecretBackend, K: IdentityBackend>(
    config: &Config,
    secrets: &S,
    identity: &K,
    username: &str,
    group: &str,
) -> Result<IdentityUser> {
    if username.is_empty()
        || !username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        || !config.keycloak.groups.iter().any(|g| g == group)
        || !GROUP_POLICIES.iter().any(|(g, _)| *g == group)
    {
        return Err(Error::InvalidConfig(
            "user name and configured infrastructure group are required".into(),
        ));
    }
    let secret_path = path(config, &format!("keycloak/users/{username}"));
    let existing = identity
        .user_exists(&config.keycloak.realm, username)
        .await?;
    let initial_password = match credential(secrets, &secret_path, "password").await? {
        Some(password) => password,
        None if existing => {
            return Err(Error::Conflict(
                "existing user has no credential custody; refusing password reset".into(),
            ));
        }
        None => ensure_secret(secrets, &secret_path, "password").await?,
    };
    Ok(IdentityUser {
        username: username.into(),
        email: format!("{username}@{}", config.dns.zone),
        groups: vec![group.into()],
        initial_password,
    })
}

pub async fn reconcile_realm<S: SecretBackend, K: IdentityBackend>(
    config: &Config,
    secrets: &S,
    identity: &K,
    users: Vec<IdentityUser>,
) -> Result<()> {
    let resources = RealmResources {
        realm: config.keycloak.realm.clone(),
        groups: config.keycloak.groups.clone(),
        clients: clients(config)?,
        users,
    };
    for secret in identity.reconcile_realm(&resources).await? {
        store(secrets, &secret.path, "client_secret", secret.value).await?;
    }
    Ok(())
}

pub fn ssh_request(role: &str, principal: &str, public_key: String) -> Result<SshSigningRequest> {
    if !matches!(
        (role, principal),
        ("operator", "ops") | ("admin", "admin" | "root")
    ) {
        return Err(Error::Forbidden(
            "viewer cannot sign; operator is restricted to ops and admin to admin/root".into(),
        ));
    }
    crate::ssh::validate_public_key(&public_key)?;
    Ok(SshSigningRequest {
        role: role.into(),
        public_key,
        principals: vec![principal.into()],
        ttl: HUMAN_TTL,
    })
}

pub fn normalized(memberships: &[Membership]) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut map = BTreeMap::new();
    for member in memberships {
        if member.subject_id.is_empty() || map.contains_key(&member.subject_id) {
            return Err(Error::Conflict(
                "invalid or duplicate authoritative identity subject".into(),
            ));
        }
        map.insert(
            member.subject_id.clone(),
            member
                .groups
                .iter()
                .filter(|group| {
                    GROUP_POLICIES
                        .iter()
                        .any(|(managed, _)| *managed == group.as_str())
                })
                .cloned()
                .collect(),
        );
    }
    Ok(map)
}

pub fn changed_subjects(
    previous: &BTreeMap<String, BTreeSet<String>>,
    current: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    previous
        .keys()
        .chain(current.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|subject| previous.get(*subject) != current.get(*subject))
        .cloned()
        .collect()
}

/// Commit the new snapshot only after every relying service confirms entitlement/session enforcement.
/// A failed target never advances freshness or hides an outstanding revocation.
pub async fn reconcile_access<
    S: SecretBackend,
    K: IdentityBackend,
    V: VmBackend,
    G: DashboardBackend,
>(
    config: &Config,
    secrets: &S,
    identity: &K,
    xo: &V,
    dashboard: &G,
) -> Result<()> {
    let state_path = path(config, "state/access");
    let mut state = secrets
        .kv_read(&state_path)
        .await?
        .map(|entry| entry.fields)
        .unwrap_or_default();
    let previous = state
        .remove("memberships")
        .map(|value| {
            serde_json::from_slice::<BTreeMap<String, BTreeSet<String>>>(
                value.expose_at_transport_boundary(),
            )
            .map_err(|_| Error::Conflict("invalid access snapshot".into()))
        })
        .transpose()?
        .unwrap_or_default();
    let previous_usernames = state
        .remove("usernames")
        .map(|value| {
            serde_json::from_slice::<BTreeMap<String, String>>(value.expose_at_transport_boundary())
                .map_err(|_| Error::Conflict("invalid access usernames snapshot".into()))
        })
        .transpose()?
        .unwrap_or_default();
    let mut memberships = identity
        .authoritative_memberships(&config.keycloak.realm)
        .await?;
    let current = normalized(&memberships)?;
    let changed = changed_subjects(&previous, &current);
    let usernames: BTreeMap<_, _> = memberships
        .iter()
        .map(|member| (member.subject_id.clone(), member.username.clone()))
        .collect();
    for subject in previous
        .keys()
        .filter(|subject| !current.contains_key(*subject))
    {
        if let Some(username) = previous_usernames.get(subject) {
            memberships.push(Membership {
                subject_id: subject.clone(),
                username: username.clone(),
                groups: vec![],
            });
        }
    }
    for subject in &changed {
        identity
            .logout_subject(&config.keycloak.realm, subject)
            .await?;
    }
    for token in secrets.human_tokens().await? {
        if changed.contains(&token.subject_id)
            || !current.contains_key(&token.subject_id)
            || current
                .get(&token.subject_id)
                .is_some_and(BTreeSet::is_empty)
        {
            secrets.revoke_token(&token.accessor).await?;
        }
    }
    xo.reconcile_human_access(&memberships, &changed).await?;
    dashboard
        .reconcile_human_access(&memberships, &changed)
        .await?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Transport("invalid system clock".into()))?
        .as_secs();
    let fields = BTreeMap::from([
        (
            "memberships".into(),
            SecretValue::new(
                serde_json::to_vec(&current)
                    .map_err(|_| Error::Transport("cannot serialize access snapshot".into()))?,
            ),
        ),
        (
            "usernames".into(),
            SecretValue::new(serde_json::to_vec(&usernames).map_err(|_| {
                Error::Transport("cannot serialize access usernames snapshot".into())
            })?),
        ),
        (
            "last_success".into(),
            SecretValue::new(now.to_string().into_bytes()),
        ),
    ]);
    store_fields(secrets, &state_path, &fields).await
}

pub async fn reconciliation_fresh<S: SecretBackend>(
    config: &Config,
    secrets: &S,
    now: SystemTime,
) -> Result<bool> {
    let Some(value) = credential(secrets, &path(config, "state/access"), "last_success").await?
    else {
        return Ok(false);
    };
    timestamp_fresh(value.expose_at_transport_boundary(), now)
}

fn timestamp_fresh(value: &[u8], now: SystemTime) -> Result<bool> {
    let timestamp = std::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| Error::Conflict("invalid access reconciliation timestamp".into()))?;
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Transport("invalid system clock".into()))?
        .as_secs();
    Ok(now >= timestamp && now - timestamp <= 120)
}

#[cfg(test)]
mod tests {
    use super::{UNIX_EPOCH, timestamp_fresh};
    use crate::Error;
    use std::time::Duration;

    #[test]
    fn reconciliation_freshness_uses_the_supplied_clock_and_two_minute_window() {
        let start = UNIX_EPOCH + Duration::from_secs(1_000);
        assert!(timestamp_fresh(b"1000", start).unwrap());
        assert!(timestamp_fresh(b"1000", start + Duration::from_secs(120)).unwrap());
        assert!(!timestamp_fresh(b"1000", start + Duration::from_secs(121)).unwrap());
        assert!(!timestamp_fresh(b"1001", start).unwrap());
        assert!(matches!(
            timestamp_fresh(b"not-a-time", start),
            Err(Error::Conflict(_))
        ));
    }
}
