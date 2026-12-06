use reqwest::Method;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use xenkeep_core::{backend::SecretBackend, *};
use xenkeep_secrets::{VaultClient, bootstrap_resources};

fn secret(value: &str) -> SecretValue {
    SecretValue::new(value.as_bytes().to_vec())
}
fn endpoint(product: &str) -> String {
    let addr = std::env::var(format!("XENKEEP_{product}_ADDR"))
        .expect("explicit compatibility URL required");
    let url = url::Url::parse(&addr).expect("compatibility URL");
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert_eq!(url.path(), "/");
    assert!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    );
    let compose: serde_yaml::Value = serde_yaml::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../compose.compatibility.yaml"
        ))
        .expect("compose compatibility file"),
    )
    .expect("compose YAML");
    let service = product.to_ascii_lowercase();
    let ports = compose["services"][service.as_str()]["ports"]
        .as_sequence()
        .expect("published compatibility port");
    let expected = format!(
        "127.0.0.1:{}:8200",
        url.port_or_known_default().expect("port")
    );
    assert!(
        ports
            .iter()
            .any(|entry| entry.as_str() == Some(expected.as_str())),
        "endpoint must exactly match this product's compose loopback port"
    );
    addr.trim_end_matches('/').to_owned()
}

#[test]
fn rejects_insecure_or_credential_bearing_endpoints() {
    for addr in [
        "http://127.0.0.1:8200",
        "https://user:password@example.test",
        "https://example.test/other",
        "https://example.test/?token=private",
    ] {
        assert!(VaultClient::new(addr, secret("not-logged"), None, "secret", "test").is_err());
    }
    assert!(
        VaultClient::new(
            "https://example.test",
            secret("not-logged"),
            None,
            "bad*mount",
            "test"
        )
        .is_err()
    );
}

#[test]
fn accepts_standard_mount_names_with_underscores() {
    assert!(
        VaultClient::new(
            "https://example.test",
            secret("test"),
            None,
            "pki_int",
            "xenkeep"
        )
        .is_ok()
    );
}
#[tokio::test]
async fn enrollment_rejects_mismatched_fqdn_and_unrestricted_network_before_io() {
    let client = VaultClient::new(
        "https://127.0.0.1:8200",
        secret("test"),
        None,
        "secret",
        "test",
    )
    .expect("valid client");
    let deployment = DeploymentId("deployment".into());
    let vm_name = "workload";
    let enrollment_request = |fqdn: &str, management_cidr: &str| EnrollmentRequest {
        deployment: deployment.clone(),
        request_marker: enrollment_marker(&deployment, vm_name),
        vm_name: vm_name.into(),
        fqdn: fqdn.into(),
        alt_names: Vec::new(),
        management_cidr: management_cidr.parse().expect("CIDR"),
        secret_paths: Vec::new(),
        ssh_principals: vec!["ops".into()],
    };
    let mismatched = enrollment_request("other.example.test", "192.0.2.0/24");
    assert!(matches!(
        client.enroll_machine(&mismatched).await,
        Err(Error::InvalidConfig(_))
    ));
    let unrestricted = enrollment_request("workload.example.test", "0.0.0.0/0");
    assert!(matches!(
        client.enroll_machine(&unrestricted).await,
        Err(Error::InvalidConfig(_))
    ));
    let mut invalid_alt_name = enrollment_request("workload.example.test", "192.0.2.0/24");
    invalid_alt_name.alt_names = vec!["../foreign.example.test".into()];
    assert!(matches!(
        client.enroll_machine(&invalid_alt_name).await,
        Err(Error::InvalidConfig(_))
    ));
}
#[tokio::test]
#[ignore = "requires the two pinned TLS services in compose.compatibility.yaml and explicit disposable tokens"]
async fn shared_vault_openbao_contract() {
    let ca = std::fs::read(std::env::var("XENKEEP_COMPAT_CA").expect("compatibility CA path"))
        .expect("compatibility CA");
    for product in ["OPENBAO", "VAULT"] {
        let addr = endpoint(product);
        let token = std::env::var(format!("XENKEEP_{product}_TOKEN"))
            .expect("explicit disposable dev token");
        let unique = format!(
            "compat-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        );
        let client = VaultClient::new(&addr, secret(&token), Some(&ca), &unique, &unique)
            .expect("TLS client");
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        for certificate in reqwest::Certificate::from_pem_bundle(&ca).expect("CA PEM bundle") {
            builder = builder.add_root_certificate(certificate);
        }
        let http = builder.build().expect("HTTP client");
        let result = exercise(&client, &http, &addr, &token, &ca, &unique).await;
        let cleanup = http
            .delete(format!("{addr}/v1/sys/mounts/{unique}"))
            .header("X-Vault-Token", &token)
            .send()
            .await;
        assert!(
            cleanup.is_ok_and(|r| r.status().is_success()),
            "temporary KV mount cleanup failed"
        );
        result.expect("shared functional compatibility contract");
    }
}
async fn api(
    http: &reqwest::Client,
    addr: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Value,
) -> Result<Value> {
    let response = http
        .request(method, format!("{addr}/v1/{path}"))
        .header("X-Vault-Token", token)
        .json(&body)
        .send()
        .await
        .map_err(|_| Error::Transport("compatibility request failed".into()))?;
    if !response.status().is_success() {
        return Err(Error::Transport("compatibility API status failed".into()));
    }
    response
        .json()
        .await
        .map_err(|_| Error::Transport("compatibility JSON failed".into()))
}
async fn exercise(
    client: &VaultClient,
    http: &reqwest::Client,
    addr: &str,
    token: &str,
    ca_pem: &[u8],
    unique: &str,
) -> Result<()> {
    assert!(!client.seal_status().await?.sealed);
    bootstrap_resources(client).await?;
    let original_ssh_ca = client.ssh_ca_public_key().await?;
    bootstrap_resources(client).await?;
    assert_eq!(client.ssh_ca_public_key().await?, original_ssh_ca);
    let policy = api(
        http,
        addr,
        token,
        Method::GET,
        "sys/policies/acl/xenkeep-provisioner",
        json!({}),
    )
    .await?;
    let policy = policy["data"]["policy"].as_str().ok_or_else(|| {
        Error::Transport("provisioner policy missing from compatibility response".into())
    })?;
    for path in [
        "auth/oidc/config",
        "auth/oidc/role/infrastructure",
        "identity/group/name/*",
        "identity/group/id/*",
        "identity/group-alias",
        "identity/entity/id/*",
    ] {
        assert!(policy.contains(path), "provisioner policy missing {path}");
    }
    assert!(
        !policy.contains("path \"identity/*\""),
        "provisioner policy must not grant blanket identity access"
    );

    let parent = api(
        http,
        addr,
        token,
        Method::POST,
        "auth/token/create",
        json!({"policies":["xenkeep-provisioner"],"ttl":"5m","renewable":false}),
    )
    .await?;
    let parent_token = parent["auth"]["client_token"]
        .as_str()
        .expect("parent token");
    let child = api(
        http,
        addr,
        parent_token,
        Method::POST,
        "auth/token/create-orphan",
        json!({"policies":["xenkeep-provisioner"],"period":"720h","renewable":true}),
    )
    .await?;
    client
        .revoke_token(&TokenAccessor(
            parent["auth"]["accessor"]
                .as_str()
                .expect("parent accessor")
                .into(),
        ))
        .await?;
    let child_token = child["auth"]["client_token"]
        .as_str()
        .expect("orphan token");
    let renewable = VaultClient::new(addr, secret(child_token), Some(ca_pem), unique, unique)?;
    let renewed = renewable.renew_self().await?;
    assert!(!renewed.expose_at_transport_boundary().is_empty());
    let lookup = api(
        http,
        addr,
        child_token,
        Method::GET,
        "auth/token/lookup-self",
        json!({}),
    )
    .await?;
    assert_eq!(lookup["data"]["orphan"], true);
    client
        .revoke_token(&TokenAccessor(
            child["auth"]["accessor"]
                .as_str()
                .expect("orphan accessor")
                .into(),
        ))
        .await?;
    let path = SecretPath {
        mount: unique.into(),
        path: format!("{unique}/vms/workload/db"),
    };
    let version = client
        .kv_patch(&path, 0, &BTreeMap::from([("a".into(), secret("first"))]))
        .await?;
    client
        .kv_patch(
            &path,
            version,
            &BTreeMap::from([("b".into(), secret("second"))]),
        )
        .await?;
    let entry = client.kv_read(&path).await?.expect("written entry");
    assert_eq!(entry.fields["a"].expose_at_transport_boundary(), b"first");
    assert_eq!(entry.fields["b"].expose_at_transport_boundary(), b"second");
    assert!(matches!(
        client.kv_patch(&path, version, &BTreeMap::new()).await,
        Err(Error::Conflict(_))
    ));
    let disposable = SecretPath {
        mount: unique.into(),
        path: format!("{unique}/bootstrap-admin"),
    };
    client
        .kv_patch(
            &disposable,
            0,
            &BTreeMap::from([("username".into(), secret("bootstrap-admin"))]),
        )
        .await?;
    client.kv_delete_all(&disposable).await?;
    assert!(client.kv_read(&disposable).await?.is_none());
    client.kv_delete_all(&disposable).await?;
    let deployment = DeploymentId(unique.into());
    let marker = enrollment_marker(&deployment, "workload");
    let management_cidr = std::env::var("XENKEEP_COMPAT_MANAGEMENT_CIDR")
        .expect("exact disposable backend ingress CIDR");
    let foreign = EnrollmentRequest {
        deployment: deployment.clone(),
        request_marker: marker.clone(),
        vm_name: "workload".into(),
        fqdn: "workload.example.test".into(),
        alt_names: Vec::new(),
        management_cidr: management_cidr.parse().expect("test CIDR"),
        secret_paths: vec![SecretPath {
            mount: unique.into(),
            path: format!("{unique}/vms/other"),
        }],
        ssh_principals: vec!["ops".into()],
    };
    assert!(matches!(
        client.enroll_machine(&foreign).await,
        Err(Error::Forbidden(_))
    ));
    let path = SecretPath {
        mount: unique.into(),
        path: format!("{unique}/vms/workload/db"),
    };
    let request = EnrollmentRequest {
        deployment: deployment.clone(),
        request_marker: marker.clone(),
        vm_name: "workload".into(),
        fqdn: "workload.example.test".into(),
        alt_names: Vec::new(),
        management_cidr: management_cidr.parse().expect("test CIDR"),
        secret_paths: vec![path],
        ssh_principals: vec!["ops".into()],
    };
    let cancelled = client.enroll_machine(&request).await?;
    client.cancel_pending_enrollment(&marker).await?;
    client.cancel_pending_enrollment(&marker).await?;
    assert!(
        client
            .unwrap_secret_id(&cancelled.wrapping_token, &cancelled.wrapping_creation_path)
            .await
            .is_err()
    );
    let enrollment = client.enroll_machine(&request).await?;
    assert!(matches!(
        client
            .unwrap_secret_id(&enrollment.wrapping_token, "wrong/path")
            .await,
        Err(Error::Forbidden(_))
    ));
    client.begin_machine_creation(&marker).await?;
    assert!(matches!(
        client.begin_machine_creation(&marker).await,
        Err(Error::Conflict(_))
    ));
    let (secret_id, accessor) = client
        .unwrap_secret_id(
            &enrollment.wrapping_token,
            &enrollment.wrapping_creation_path,
        )
        .await?;
    assert!(
        client
            .unwrap_secret_id(
                &enrollment.wrapping_token,
                &enrollment.wrapping_creation_path
            )
            .await
            .is_err()
    );
    let (_, login_accessor) = client
        .approle_login(&enrollment.role_id, &secret_id)
        .await?;
    let vm = ManagedVm {
        id: VmId(unique.into()),
        name: "workload".into(),
        ownership: Ownership {
            deployment,
            request_marker: marker.clone(),
        },
        resources: VmResources {
            vcpus: 1,
            memory_bytes: 1024,
            disk_bytes: 1024,
        },
        power_state: VmPowerState::Stopped,
    };
    client.bind_machine(&vm).await?;
    let deleted_alias = http
        .delete(format!(
            "{addr}/v1/{unique}/metadata/{unique}/state/enrollments/{unique}"
        ))
        .header("X-Vault-Token", token)
        .send()
        .await
        .map_err(|_| Error::Transport("compatibility alias removal failed".into()))?;
    assert!(deleted_alias.status().is_success());
    let mut running = vm.clone();
    running.power_state = VmPowerState::Running;
    client.bind_machine(&running).await?;
    let mut drifted = running.clone();
    drifted.resources.vcpus += 1;
    assert!(matches!(
        client.bind_machine(&drifted).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        client.machine_vm_by_request_marker(&marker).await?,
        Some(vm.clone())
    );
    assert!(matches!(
        client.cancel_pending_enrollment(&marker).await,
        Err(Error::Conflict(_))
    ));
    // Guest issuance uses the same exact-FQDN role and must be discovered without trusting its ledger.
    let issued = api(
        http,
        addr,
        token,
        Method::POST,
        &format!("pki_int/issue/{}", machine_role("workload")),
        json!({"common_name":"workload.example.test","ttl":"5m"}),
    )
    .await?;
    let serial = CertificateSerial(
        issued["data"]["serial_number"]
            .as_str()
            .expect("serial")
            .into(),
    );
    let handles = client.machine_handles(&vm.id).await?;
    assert!(handles.secret_ids.contains(&accessor));
    assert!(handles.tokens.contains(&login_accessor));
    assert!(handles.certificates.contains(&serial));
    assert!(!client.rotate_machine_secret_id(&running).await?);
    let rotation_path = SecretPath {
        mount: unique.into(),
        path: format!("{unique}/state/vms/{marker}"),
    };
    let pending = client
        .kv_read(&rotation_path)
        .await?
        .expect("pending rotation state");
    let rotation_id = String::from_utf8(
        pending.fields["rotation_request"]
            .expose_at_transport_boundary()
            .to_vec(),
    )
    .expect("rotation id");
    let wrapper = SecretValue::new(
        pending.fields["rotation_wrapper_token"]
            .expose_at_transport_boundary()
            .to_vec(),
    );
    let creation_path = String::from_utf8(
        pending.fields["rotation_creation_path"]
            .expose_at_transport_boundary()
            .to_vec(),
    )
    .expect("rotation path");
    let (rotated_secret, rotated_secret_accessor) =
        client.unwrap_secret_id(&wrapper, &creation_path).await?;
    let (_, rotated_token_accessor) = client
        .approle_login(&enrollment.role_id, &rotated_secret)
        .await?;
    client
        .kv_patch(
            &rotation_path,
            pending.version,
            &BTreeMap::from([
                ("rotation_phase".into(), secret("staged")),
                (
                    "rotation_secret_id_accessor".into(),
                    secret(&rotated_secret_accessor.0),
                ),
                (
                    "rotation_wrapper_token".into(),
                    SecretValue::new(Vec::new()),
                ),
            ]),
        )
        .await?;
    let staged = client
        .kv_read(&rotation_path)
        .await?
        .expect("staged rotation state");
    assert!(!client.rotate_machine_secret_id(&running).await?);
    let staged_handles = client.machine_handles(&vm.id).await?;
    assert!(staged_handles.secret_ids.contains(&accessor));
    assert!(staged_handles.tokens.contains(&login_accessor));
    client
        .kv_patch(
            &rotation_path,
            staged.version,
            &BTreeMap::from([
                ("rotation_ack".into(), secret(&rotation_id)),
                ("rotation_phase".into(), secret("acknowledged")),
                (
                    "rotation_token_accessor".into(),
                    secret(&rotated_token_accessor.0),
                ),
            ]),
        )
        .await?;
    assert!(client.rotate_machine_secret_id(&running).await?);
    let rotated = client.machine_handles(&vm.id).await?;
    assert!(rotated.secret_ids.contains(&rotated_secret_accessor));
    assert!(rotated.tokens.contains(&rotated_token_accessor));
    assert!(!rotated.secret_ids.contains(&accessor));
    assert!(!rotated.tokens.contains(&login_accessor));
    assert!(
        client
            .approle_login(&enrollment.role_id, &secret_id)
            .await
            .is_err()
    );
    client.revoke_token(&rotated_token_accessor).await?;
    client
        .revoke_secret_id(&vm.id, &rotated_secret_accessor)
        .await?;
    client.revoke_certificate(&serial).await?;
    let public_key = std::env::var("XENKEEP_COMPAT_SSH_PUBLIC_KEY")
        .expect("explicit disposable SSH public key required");
    let certificate = client
        .sign_ssh(&SshSigningRequest {
            role: "operator".into(),
            public_key,
            principals: vec!["ops".into()],
            ttl: Duration::from_secs(8 * 3600),
        })
        .await?;
    assert!(certificate.contains("-cert-v01@openssh.com"));
    client.begin_teardown(&vm.id).await?;
    client.complete_teardown(&vm.id).await?;
    let idp_marker = enrollment_marker(&DeploymentId(unique.into()), "idp");
    let state_only_marker = enrollment_marker(&DeploymentId(unique.into()), "stateonly");
    let state_only = EnrollmentRequest {
        deployment: DeploymentId(unique.into()),
        request_marker: state_only_marker,
        vm_name: "stateonly".into(),
        fqdn: "stateonly.example.test".into(),
        alt_names: Vec::new(),
        management_cidr: management_cidr.parse().expect("test CIDR"),
        secret_paths: vec![SecretPath {
            mount: unique.into(),
            path: format!("{unique}/state/access"),
        }],
        ssh_principals: vec!["ops".into()],
    };
    assert!(matches!(
        client.enroll_machine(&state_only).await,
        Err(Error::Forbidden(_))
    ));
    let idp_request = EnrollmentRequest {
        deployment: DeploymentId(unique.into()),
        request_marker: idp_marker.clone(),
        vm_name: "idp".into(),
        fqdn: "idp.example.test".into(),
        alt_names: Vec::new(),
        management_cidr: management_cidr.parse().expect("test CIDR"),
        secret_paths: [
            "keycloak/admin",
            "keycloak/db",
            "keycloak/clients/xenkeep-provisioner",
            "keycloak/clients/grafana",
            "grafana/admin",
            "login/xo",
            "state/access",
        ]
        .into_iter()
        .map(|path| SecretPath {
            mount: unique.into(),
            path: format!("{unique}/{path}"),
        })
        .collect(),
        ssh_principals: vec!["ops".into()],
    };
    client.enroll_machine(&idp_request).await?;
    let policy = api(
        http,
        addr,
        token,
        Method::GET,
        &format!("sys/policies/acl/{}", machine_role("idp")),
        json!({}),
    )
    .await?;
    let policy = policy["data"]["policy"]
        .as_str()
        .ok_or_else(|| Error::Transport("idp policy missing from compatibility response".into()))?;
    for path in [
        format!("{unique}/data/{unique}/keycloak/admin"),
        format!("{unique}/data/{unique}/keycloak/db"),
        format!("{unique}/data/{unique}/keycloak/clients/xenkeep-provisioner"),
        format!("{unique}/data/{unique}/keycloak/clients/grafana"),
        format!("{unique}/data/{unique}/grafana/admin"),
        format!("{unique}/data/{unique}/login/xo"),
    ] {
        assert!(policy.contains(&path), "idp policy missing {path}");
    }
    let access_state = format!(
        "path \"{unique}/data/{unique}/state/access\" {{ capabilities = [\"read\",\"create\",\"update\",\"patch\"] }}"
    );
    assert!(policy.contains(&access_state));
    assert!(policy.contains("auth/token/accessors"));
    assert!(policy.contains("auth/token/revoke-accessor"));
    assert!(policy.contains("identity/entity/id/*"));
    assert!(!policy.contains("identity/*") && !policy.contains("auth/token/create"));
    assert!(!policy.contains("login/other") && !policy.contains("keycloak/clients/other"));
    client.cancel_pending_enrollment(&idp_marker).await?;
    Ok(())
}
