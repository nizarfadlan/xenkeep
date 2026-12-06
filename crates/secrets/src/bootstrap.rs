use crate::{
    VaultClient,
    client::{invalid, malformed, string, text},
};
use reqwest::Method;
use serde_json::json;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
};
use xenkeep_core::{backend::SecretBackend, backup::age_armor, *};

pub(crate) async fn initialize(
    client: &VaultClient,
    request: &BootstrapRequest,
) -> Result<BootstrapOutput> {
    if client.seal_status().await?.initialized {
        return Err(Error::Conflict(
            "backend already initialized; no initialization replay".into(),
        ));
    }
    let body = if request.recovery_seal {
        json!({"recovery_shares":5,"recovery_threshold":3})
    } else {
        json!({"secret_shares":5,"secret_threshold":3})
    };
    let value = match client.api(Method::POST, &["sys", "init"], Some(body)).await {
        Err(Error::AmbiguousOutcome(_)) => {
            let status = client.api(Method::GET, &["sys", "init"], None).await;
            let message = if status.is_ok_and(|value| value["initialized"] == true) {
                "backend initialized but custody output may be lost; recovery required, do not reinitialize"
            } else {
                "initialization outcome unknown; inspect initialized status and recover before retry"
            };
            return Err(Error::AmbiguousOutcome(message.into()));
        }
        other => other?,
    };
    let key_field = if request.recovery_seal {
        "recovery_keys_base64"
    } else {
        "keys_base64"
    };
    let shares = value[key_field].as_array().ok_or_else(|| {
        Error::AmbiguousOutcome("initialization custody response invalid; do not replay".into())
    })?;
    if shares.len() != 5 {
        return Err(Error::AmbiguousOutcome(
            "initialized backend returned unexpected custody outputs; recover without replay"
                .into(),
        ));
    }
    Ok(BootstrapOutput {
        shares: shares
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(|share| SecretValue::new(share.as_bytes().to_vec()))
                    .ok_or_else(malformed)
            })
            .collect::<Result<_>>()?,
        root_token: SecretValue::new(string(&value, "root_token")?.into_bytes()),
    })
}

pub fn persist_bootstrap_output(
    output: &BootstrapOutput,
    share_recipients: &[String],
    root_recipient: &str,
    seal: &str,
    path: &Path,
) -> Result<()> {
    if output.shares.len() != 5
        || share_recipients.len() != 5
        || share_recipients
            .iter()
            .enumerate()
            .any(|(index, recipient)| share_recipients[..index].contains(recipient))
        || share_recipients
            .iter()
            .any(|recipient| recipient == root_recipient)
    {
        return Err(Error::InvalidConfig(
            "five distinct share recipients and a separate root-token recipient are required"
                .into(),
        ));
    }
    let encrypted_shares = output
        .shares
        .iter()
        .zip(share_recipients)
        .map(|(share, recipient)| {
            age_armor(
                share.expose_at_transport_boundary(),
                std::slice::from_ref(recipient),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let encrypted_root_token = age_armor(
        output.root_token.expose_at_transport_boundary(),
        &[root_recipient.to_owned()],
    )?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| {
        Error::Conflict("recovery output must be a new writable protected file".into())
    })?;
    let value = json!({
        "format": 2,
        "seal": seal,
        "encrypted_shares": encrypted_shares,
        "encrypted_root_token": encrypted_root_token
    });
    let bytes = serde_json::to_vec(&value).map_err(|_| malformed())?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| {
            Error::Transport(
                "encrypted custody output persistence failed; do not reinitialize".into(),
            )
        })?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)
        .and_then(|file| file.sync_all())
        .map_err(|_| Error::Transport("custody directory fsync failed".into()))?;
    Ok(())
}
fn account(addr: &str, realm: &str) -> Result<String> {
    let mut url = url::Url::parse(addr).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || realm.is_empty()
        || realm.contains('|')
    {
        return Err(invalid());
    }
    url.set_fragment(None);
    Ok(format!("{}|{}", url.as_str().trim_end_matches('/'), realm))
}
fn entry(addr: &str, realm: &str) -> Result<keyring::Entry> {
    keyring::Entry::new("xenkeep", &account(addr, realm)?).map_err(|_| custody_error())
}
fn custody_error() -> Error {
    Error::Transport("OS credential store unavailable; unlock/install Keychain or Secret Service; no file fallback".into())
}
pub fn load_operator_token(addr: &str, realm: &str) -> Result<SecretValue> {
    Ok(SecretValue::new(
        entry(addr, realm)?
            .get_password()
            .map_err(|_| custody_error())?
            .into_bytes(),
    ))
}
pub fn store_operator_token(addr: &str, realm: &str, token: &SecretValue) -> Result<()> {
    let entry = entry(addr, realm)?;
    entry
        .set_password(text(token)?)
        .map_err(|_| custody_error())?;
    if entry
        .get_password()
        .map_err(|_| custody_error())?
        .as_bytes()
        != token.expose_at_transport_boundary()
    {
        return Err(custody_error());
    }
    Ok(())
}
pub async fn migrate_operator_token(
    client: &VaultClient,
    addr: &str,
    realm: &str,
    xo_path: &SecretPath,
) -> Result<VaultClient> {
    if xo_path.mount != client.mount || !xo_path.path.starts_with(&format!("{}/", client.prefix)) {
        return Err(invalid());
    }
    if client.kv_read(xo_path).await?.is_none() {
        return Err(Error::Conflict(
            "XO credential transfer must be verified before root migration".into(),
        ));
    }
    let initial = client
        .api(Method::GET, &["auth", "token", "lookup-self"], None)
        .await?;
    let root_accessor = string(&initial["data"], "accessor")?;
    let path = SecretPath {
        mount: client.mount.clone(),
        path: format!("{}/state/operator-migration", client.prefix),
    };
    let version = client
        .kv_read(&path)
        .await?
        .map_or(0, |entry| entry.version);
    client
        .kv_patch(
            &path,
            version,
            &std::collections::BTreeMap::from([
                (
                    "root_accessor".into(),
                    SecretValue::new(root_accessor.into_bytes()),
                ),
                ("phase".into(), SecretValue::new(b"pending".to_vec())),
                (
                    "xo_mount".into(),
                    SecretValue::new(xo_path.mount.as_bytes().to_vec()),
                ),
                (
                    "xo_path".into(),
                    SecretValue::new(xo_path.path.as_bytes().to_vec()),
                ),
            ]),
        )
        .await?;
    let value = client.api(Method::POST,&["auth","token","create-orphan"],Some(json!({"policies":["xenkeep-provisioner"],"no_parent":true,"renewable":true,"period":"720h","display_name":"xenkeep-provisioner"}))).await?;
    let token = SecretValue::new(string(&value["auth"], "client_token")?.into_bytes());
    if let Err(error) = store_operator_token(addr, realm, &token) {
        client
            .revoke_token(&TokenAccessor(string(&value["auth"], "accessor")?))
            .await?;
        return Err(error);
    }
    let replacement = VaultClient {
        http: client.http.clone(),
        addr: client.addr.clone(),
        token,
        mount: client.mount.clone(),
        prefix: client.prefix.clone(),
        ca_bundle: client.ca_bundle.clone(),
    };
    replacement
        .api(Method::GET, &["auth", "token", "lookup-self"], None)
        .await?;
    finish_operator_migration(&replacement).await?;
    Ok(replacement)
}
pub async fn finish_operator_migration(client: &VaultClient) -> Result<()> {
    let path = SecretPath {
        mount: client.mount.clone(),
        path: format!("{}/state/operator-migration", client.prefix),
    };
    let Some(entry) = client.kv_read(&path).await? else {
        return Ok(());
    };
    if entry
        .fields
        .get("phase")
        .is_some_and(|v| v.expose_at_transport_boundary() == b"complete")
    {
        return Ok(());
    }
    let accessor = text(entry.fields.get("root_accessor").ok_or_else(malformed)?)?;
    let current = client
        .api(Method::GET, &["auth", "token", "lookup-self"], None)
        .await?;
    if current["data"]["accessor"] == accessor
        || !current["data"]["policies"]
            .as_array()
            .is_some_and(|policies| policies.iter().any(|p| p == "xenkeep-provisioner"))
    {
        return Err(Error::Forbidden(
            "migration completion requires keychain-held scoped orphan credential".into(),
        ));
    }
    let xo_path = SecretPath {
        mount: text(entry.fields.get("xo_mount").ok_or_else(malformed)?)?.into(),
        path: text(entry.fields.get("xo_path").ok_or_else(malformed)?)?.into(),
    };
    if xo_path.mount != client.mount || !xo_path.path.starts_with(&format!("{}/", client.prefix)) {
        return Err(invalid());
    }
    if client.kv_read(&xo_path).await?.is_none() {
        return Err(Error::Conflict(
            "scoped credential cannot read transferred XO credential; retaining root authority"
                .into(),
        ));
    }
    let method = Method::from_bytes(b"LIST").map_err(|_| invalid())?;
    let accessors = client
        .api(method, &["auth", "token", "accessors"], None)
        .await?;
    if accessors["data"]["keys"]
        .as_array()
        .ok_or_else(malformed)?
        .iter()
        .any(|value| value == accessor)
    {
        client.revoke_token(&TokenAccessor(accessor.into())).await?;
    }
    client
        .kv_patch(
            &path,
            entry.version,
            &std::collections::BTreeMap::from([(
                "phase".into(),
                SecretValue::new(b"complete".to_vec()),
            )]),
        )
        .await?;
    Ok(())
}
pub async fn bootstrap_resources(client: &VaultClient) -> Result<()> {
    client.ensure_mount(&client.mount, "kv", true).await?;
    for (mount, kind) in [
        ("pki", "pki"),
        ("pki_int", "pki"),
        ("ssh-client-signer", "ssh"),
    ] {
        client.ensure_mount(mount, kind, false).await?;
    }
    client.ensure_approle().await?;
    let prefix = &client.prefix;
    let mount = &client.mount;
    client
        .put_policy(
            "infra-viewer",
            &format!("path \"{mount}/metadata/{prefix}/*\" {{ capabilities = [\"list\"] }}"),
        )
        .await?;
    client
        .put_policy(
            "infra-operator",
            &format!(
                "path \"{mount}/data/{prefix}/vms/*\" {{ capabilities = [\"read\",\"create\",\"update\"] }}\npath \"{mount}/metadata/{prefix}/vms/*\" {{ capabilities = [\"list\",\"read\"] }}\npath \"ssh-client-signer/sign/operator\" {{ capabilities = [\"update\"] }}"
            ),
        )
        .await?;
    client
        .put_policy(
            "infra-admin",
            &format!(
                "path \"{mount}/data/{prefix}/*\" {{ capabilities = [\"read\",\"create\",\"update\"] }}\npath \"ssh-client-signer/sign/admin\" {{ capabilities = [\"update\"] }}\npath \"{mount}/metadata/{prefix}/*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }}\npath \"sys/mounts*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }}\npath \"sys/auth*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }}\npath \"sys/policies/acl/*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }}\npath \"pki/*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }}\npath \"pki_int/*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }}\npath \"ssh-client-signer/*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\"] }}"
            ),
        )
        .await?;
    let provisioner = format!(
        "path \"{mount}/*\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\",\"patch\"] }}\n"
    );
    let mut policy = provisioner;
    for path in [
        "sys/mounts*",
        "sys/auth*",
        "sys/policies/acl/*",
        "auth/approle/*",
        "auth/token/*",
        "pki/*",
        "pki_int/*",
        "ssh-client-signer/*",
        "sys/storage/raft/*",
        "sys/audit*",
    ] {
        policy.push_str(&format!("path \"{path}\" {{ capabilities = [\"create\",\"read\",\"update\",\"delete\",\"list\",\"sudo\"] }}\n"));
    }
    for (path, capabilities) in [
        ("auth/oidc/config", "[\"create\",\"read\",\"update\"]"),
        (
            "auth/oidc/role/infrastructure",
            "[\"create\",\"read\",\"update\"]",
        ),
        ("identity/group/name/*", "[\"read\"]"),
        ("identity/group", "[\"create\",\"update\"]"),
        ("identity/group/id/*", "[\"read\",\"update\"]"),
        ("identity/group-alias", "[\"create\",\"update\"]"),
        ("identity/entity/id/*", "[\"read\"]"),
    ] {
        policy.push_str(&format!(
            "path \"{path}\" {{ capabilities = {capabilities} }}\n"
        ));
    }
    client.put_policy("xenkeep-provisioner", &policy).await?;
    for (mount, ttl) in [("pki", "87600h"), ("pki_int", "43800h")] {
        client
            .api(
                Method::POST,
                &["sys", "mounts", mount, "tune"],
                Some(json!({"max_lease_ttl":ttl})),
            )
            .await?;
    }
    if client
        .raw(Method::GET, &["pki", "ca", "pem"], None, None, false, None)
        .await?
        .is_none_or(|bytes| bytes.is_empty())
    {
        client
            .api(
                Method::POST,
                &["pki", "root", "generate", "internal"],
                Some(json!({"common_name":"xenkeep infrastructure root","ttl":"87600h"})),
            )
            .await?;
    }
    if client
        .raw(
            Method::GET,
            &["pki_int", "ca", "pem"],
            None,
            None,
            false,
            None,
        )
        .await?
        .is_none_or(|bytes| bytes.is_empty())
    {
        let csr = client
            .api(
                Method::POST,
                &["pki_int", "intermediate", "generate", "internal"],
                Some(json!({"common_name":"xenkeep infrastructure intermediate"})),
            )
            .await?;
        let signed = client
            .api(
                Method::POST,
                &["pki", "root", "sign-intermediate"],
                Some(
                    json!({"csr":string(&csr["data"],"csr")?,"format":"pem_bundle","ttl":"43800h"}),
                ),
            )
            .await?;
        client
            .api(
                Method::POST,
                &["pki_int", "intermediate", "set-signed"],
                Some(json!({"certificate":string(&signed["data"],"certificate")?})),
            )
            .await?;
    }
    for mount in ["pki", "pki_int"] {
        client.api(Method::POST,&[mount,"config","urls"],Some(json!({"issuing_certificates":format!("{}v1/{mount}/ca",client.addr),"crl_distribution_points":format!("{}v1/{mount}/crl",client.addr)}))).await?;
    }
    if !client.ssh_ca_configured().await? {
        client
            .api(
                Method::POST,
                &["ssh-client-signer", "config", "ca"],
                Some(json!({"generate_signing_key":true})),
            )
            .await?;
    }
    for (role, principals) in [("operator", "ops"), ("admin", "admin,root")] {
        client.api(Method::POST,&["ssh-client-signer","roles",role],Some(json!({"key_type":"ca","allow_user_certificates":true,"allowed_users":principals,"default_user":principals.split(',').next(),"ttl":"8h","max_ttl":"8h","allowed_extensions":"permit-pty,permit-port-forwarding"}))).await?;
    }
    Ok(())
}

#[cfg(test)]
mod custody_tests {
    use super::*;
    use std::io::Read;

    fn decrypt(encrypted: &str, identity: &age::x25519::Identity) -> Option<Vec<u8>> {
        let decryptor =
            age::Decryptor::new(age::armor::ArmoredReader::new(encrypted.as_bytes())).ok()?;
        let mut reader = decryptor
            .decrypt(std::iter::once(identity as &dyn age::Identity))
            .ok()?;
        let mut plaintext = Vec::new();
        reader.read_to_end(&mut plaintext).ok()?;
        Some(plaintext)
    }

    #[test]
    fn bootstrap_shares_and_root_token_are_separately_custodied() {
        let identities: Vec<_> = (0..6).map(|_| age::x25519::Identity::generate()).collect();
        let recipients: Vec<_> = identities[..5]
            .iter()
            .map(|identity| identity.to_public().to_string())
            .collect();
        let root_recipient = identities[5].to_public().to_string();
        let output = BootstrapOutput {
            shares: (0..5)
                .map(|index| SecretValue::new(format!("share-{index}").into_bytes()))
                .collect(),
            root_token: SecretValue::new(b"root-token".to_vec()),
        };
        let directory = tempfile::tempdir().expect("private custody directory");
        let path = directory.path().join("bootstrap.json");
        persist_bootstrap_output(&output, &recipients, &root_recipient, "shamir", &path)
            .expect("persist encrypted custody");
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("custody file"))
                .expect("custody JSON");
        assert_eq!(value["format"], 2);
        assert_eq!(value["seal"], "shamir");
        let shares = value["encrypted_shares"]
            .as_array()
            .expect("encrypted shares");
        assert_eq!(shares.len(), 5);
        for (share_index, encrypted) in shares.iter().enumerate() {
            let encrypted = encrypted.as_str().expect("armored share");
            for (identity_index, identity) in identities[..5].iter().enumerate() {
                let expected = (share_index == identity_index)
                    .then_some(format!("share-{share_index}").into_bytes());
                assert_eq!(decrypt(encrypted, identity), expected);
            }
            assert!(decrypt(encrypted, &identities[5]).is_none());
        }
        let encrypted_root = value["encrypted_root_token"]
            .as_str()
            .expect("armored root token");
        for (index, identity) in identities.iter().enumerate() {
            assert_eq!(
                decrypt(encrypted_root, identity),
                (index == 5).then(|| b"root-token".to_vec())
            );
        }
    }
}
