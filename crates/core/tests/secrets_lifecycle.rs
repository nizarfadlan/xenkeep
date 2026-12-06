use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use xenkeep_core::{
    backend::{DnsBackend, SecretBackend, VmBackend, VmInventoryEntry},
    engine::{SecretInfrastructure, SecretsEngine, VmDnsEngine, revoke_machine},
    enrollment::GuestPublicConfig,
    *,
};

fn config() -> Config {
    let mut config: Config = serde_yaml::from_str(r#"
xo: {url: 'https://xo.invalid', token_path: tenant/login/xo, pool: pool, template: debian, network: management, sr: local}
dns: {zone: test.invalid, cidr: 192.0.2.0/24, resolver: 192.0.2.10}
secrets: {addr: 'https://bao.invalid:8200', kv_mount: custom, kv_prefix: tenant}
management: {user: operator, identity_ref: 'keyring:test', known_hosts: unused}
infra: {host: infra01, address: 192.0.2.10, profile: small}
keycloak: {host: idp01, address: 192.0.2.11, profile: small}
observability: {host: obs01, address: 192.0.2.12, profile: small}
profiles: {small: {vcpu: 1, memory_gb: 1, disk_gb: 8}}
vms: [{name: app01, profile: small, secrets: [db], ssh_principals: [ops]}]
stages: {infra: none, idp: none, oidc: none}
"#).unwrap();
    static HOSTS_DIR: LazyLock<tempfile::TempDir> = LazyLock::new(|| tempfile::tempdir().unwrap());
    static NEXT_HOSTS: AtomicUsize = AtomicUsize::new(0);
    config.management.known_hosts = HOSTS_DIR.path().join(format!(
        "known_hosts-{}",
        NEXT_HOSTS.fetch_add(1, Ordering::Relaxed)
    ));
    config
}

#[derive(Default)]
struct State {
    events: Vec<String>,
    vm: Option<ManagedVm>,
    bound: Option<ManagedVm>,
    dns: BTreeMap<String, ManagedDnsRecord>,
    marker: Option<String>,
    machine_name: String,
    sealed: bool,
    fail_token: bool,
    fail_complete: bool,
    wrong_path: bool,
    consumed: bool,
    creates: usize,
    cloud_init: String,
    selected: Vec<(String, String)>,
    lost_create: bool,
    hide_lost_create: bool,
    clone_attempted: bool,
    fail_bind: bool,
    uuid_bound: bool,
    include_bootstrap_admin: bool,
}
#[derive(Clone, Default)]
struct Backend(Arc<Mutex<State>>);
fn secret(value: &str) -> SecretValue {
    SecretValue::new(value.as_bytes().to_vec())
}
fn enrollment(marker: &str, vm_name: &str, wrong: bool) -> MachineEnrollment {
    MachineEnrollment {
        request_marker: marker.into(),
        role_id: "public-role-id".into(),
        wrapping_token: secret("single-use-wrapper"),
        wrapping_accessor: WrappingTokenAccessor("wrapper-accessor".into()),
        wrapping_creation_path: if wrong {
            "auth/approle/role/foreign/secret-id".into()
        } else {
            format!(
                "auth/approle/role/{}/secret-id",
                xenkeep_core::model::machine_role(vm_name)
            )
        },
        expires_in: Duration::from_secs(600),
    }
}
impl SecretBackend for Backend {
    async fn seal_status(&self) -> Result<SealStatus> {
        Ok(SealStatus {
            initialized: true,
            sealed: self.0.lock().unwrap().sealed,
            threshold: 3,
            progress: 0,
        })
    }
    async fn bootstrap(&self, _: &BootstrapRequest) -> Result<BootstrapOutput> {
        panic!("unexpected initialization")
    }
    async fn unseal(&self, _: &SecretValue) -> Result<SealStatus> {
        panic!("unexpected unseal")
    }
    async fn kv_read(&self, path: &SecretPath) -> Result<Option<KvEntry>> {
        let state = self.0.lock().unwrap();
        if state.include_bootstrap_admin
            && path.mount == "custom"
            && path.path == "tenant/keycloak/admin"
        {
            return Ok(Some(KvEntry {
                version: 1,
                fields: BTreeMap::from([("password".into(), secret("bootstrap-password"))]),
            }));
        }
        Ok(None)
    }
    async fn kv_patch(
        &self,
        _: &SecretPath,
        _: u64,
        _: &BTreeMap<String, SecretValue>,
    ) -> Result<u64> {
        panic!("unexpected KV write")
    }
    async fn find_machine_enrollment(&self, marker: &str) -> Result<Option<MachineEnrollment>> {
        let state = self.0.lock().unwrap();
        if state.consumed {
            return Err(Error::Conflict("wrapping token already consumed".into()));
        }
        Ok(state
            .marker
            .as_ref()
            .filter(|stored| stored.as_str() == marker)
            .map(|_| enrollment(marker, &state.machine_name, state.wrong_path)))
    }
    async fn machine_vm_by_request_marker(&self, marker: &str) -> Result<Option<ManagedVm>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .bound
            .as_ref()
            .filter(|vm| vm.ownership.request_marker == marker)
            .cloned())
    }
    async fn enroll_machine(&self, request: &EnrollmentRequest) -> Result<MachineEnrollment> {
        let mut state = self.0.lock().unwrap();
        state.events.push("enroll".into());
        state.marker = Some(request.request_marker.clone());
        state.machine_name = request.vm_name.clone();
        state.selected = request
            .secret_paths
            .iter()
            .map(|path| (path.mount.clone(), path.path.clone()))
            .collect();
        Ok(enrollment(
            &request.request_marker,
            &request.vm_name,
            state.wrong_path,
        ))
    }
    async fn begin_machine_creation(&self, marker: &str) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        if state.marker.as_deref() != Some(marker) || state.clone_attempted {
            return Err(Error::Conflict("clone claim unavailable".into()));
        }
        state.clone_attempted = true;
        state.events.push("clone-claim".into());
        Ok(())
    }
    async fn bind_machine(&self, vm: &ManagedVm) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.events.push("bind".into());
        state.bound = Some(vm.clone());
        if std::mem::take(&mut state.fail_bind) {
            return Err(Error::Transport("UUID ledger write interrupted".into()));
        }
        state.uuid_bound = true;
        Ok(())
    }
    async fn rotate_machine_secret_id(&self, vm: &ManagedVm) -> Result<bool> {
        let mut state = self.0.lock().unwrap();
        if state.bound.as_ref() != Some(vm) {
            return Err(Error::Conflict("wrong rotation target".into()));
        }
        state.events.push("rotate-credential".into());
        Ok(true)
    }
    async fn begin_teardown(&self, _: &VmId) -> Result<()> {
        self.0.lock().unwrap().events.push("teardown".into());
        Ok(())
    }
    async fn cancel_pending_enrollment(&self, _: &str) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        assert!(state.vm.is_none() && state.bound.is_none());
        state.events.push("cancel-pending".into());
        state.marker = None;
        state.clone_attempted = false;
        state.wrong_path = false;
        Ok(())
    }
    async fn machine_handles(&self, vm: &VmId) -> Result<RevocationHandles> {
        let mut state = self.0.lock().unwrap();
        if !state.uuid_bound || state.bound.as_ref().is_none_or(|bound| &bound.id != vm) {
            return Err(Error::Conflict("ledger absent".into()));
        }
        state.events.push("reconcile-handles".into());
        Ok(RevocationHandles {
            vm_id: vm.clone(),
            pending_wrappers: vec![WrappingTokenAccessor("wrapper-accessor".into())],
            secret_ids: vec![SecretIdAccessor("secretid-accessor".into())],
            tokens: vec![TokenAccessor("login-accessor".into())],
            certificates: vec![CertificateSerial("01:02".into())],
        })
    }
    async fn revoke_wrapping_token(&self, accessor: &WrappingTokenAccessor) -> Result<()> {
        assert_eq!(accessor.0, "wrapper-accessor");
        self.0.lock().unwrap().events.push("wrapper".into());
        Ok(())
    }
    async fn revoke_secret_id(&self, _: &VmId, accessor: &SecretIdAccessor) -> Result<()> {
        assert_eq!(accessor.0, "secretid-accessor");
        self.0.lock().unwrap().events.push("secret-id".into());
        Ok(())
    }
    async fn revoke_token(&self, accessor: &TokenAccessor) -> Result<()> {
        assert_eq!(accessor.0, "login-accessor");
        let mut state = self.0.lock().unwrap();
        state.events.push("login-token".into());
        if std::mem::take(&mut state.fail_token) {
            return Err(Error::Transport("token revocation unavailable".into()));
        }
        Ok(())
    }
    async fn revoke_certificate(&self, serial: &CertificateSerial) -> Result<()> {
        assert_eq!(serial.0, "01:02");
        self.0.lock().unwrap().events.push("certificate".into());
        Ok(())
    }
    async fn complete_teardown(&self, _: &VmId) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        assert!(state.vm.is_none() && state.dns.is_empty());
        state.events.push("complete".into());
        if std::mem::take(&mut state.fail_complete) {
            return Err(Error::Transport("completion response lost".into()));
        }
        Ok(())
    }
    async fn purge_application_secrets(&self, _: &VmId) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        assert!(state.vm.is_none() && state.dns.is_empty());
        state.events.push("purge".into());
        Ok(())
    }
    async fn sign_certificate(&self, _: &CertificateRequest) -> Result<IssuedCertificate> {
        panic!("unexpected certificate issuance")
    }
    async fn sign_ssh(&self, _: &SshSigningRequest) -> Result<String> {
        panic!("unexpected SSH signing")
    }
    async fn snapshot(&self) -> Result<SecretValue> {
        panic!("unexpected snapshot")
    }
    async fn restore_snapshot(&self, _: &SecretValue) -> Result<()> {
        panic!("unexpected restore")
    }
}
impl VmBackend for Backend {
    async fn resolve_inventory(&self, _: &InventorySelection) -> Result<ResolvedInventory> {
        Ok(ResolvedInventory {
            pool_id: "pool".into(),
            template_id: "template".into(),
            network_id: "network".into(),
            sr_id: "sr".into(),
        })
    }
    async fn check_capabilities(
        &self,
        _: &ResolvedInventory,
        _: &[VmCapability],
    ) -> Result<CapabilityEvidence> {
        Ok(CapabilityEvidence {
            swagger_digest: "fixture".into(),
        })
    }
    async fn find_by_name(&self, _: &str, name: &str) -> Result<Vec<VmInventoryEntry>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .vm
            .as_ref()
            .filter(|vm| vm.name == name)
            .map(|vm| {
                vec![VmInventoryEntry {
                    id: vm.id.clone(),
                    name: vm.name.clone(),
                    managed: Some(vm.clone()),
                }]
            })
            .unwrap_or_default())
    }
    async fn find_by_request(&self, owner: &Ownership) -> Result<Vec<ManagedVm>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .vm
            .as_ref()
            .filter(|vm| &vm.ownership == owner)
            .cloned()
            .into_iter()
            .collect())
    }
    async fn create_stopped(&self, request: &CreateVmRequest) -> Result<ManagedVm> {
        let mut state = self.0.lock().unwrap();
        assert!(state.marker.is_some());
        state.events.push("clone".into());
        state.creates += 1;
        state.cloud_init =
            String::from_utf8(request.cloud_init.expose_at_transport_boundary().to_vec()).unwrap();
        let vm = ManagedVm {
            id: VmId("xo-vm-uuid".into()),
            name: request.name.clone(),
            ownership: request.ownership.clone(),
            resources: request.resources.clone(),
            power_state: VmPowerState::Stopped,
        };
        state.vm = Some(vm.clone());
        if std::mem::take(&mut state.lost_create) {
            if state.hide_lost_create {
                state.vm = None;
            }
            return Err(Error::AmbiguousOutcome("clone response lost".into()));
        }
        Ok(vm)
    }
    async fn start(&self, vm: &ManagedVm) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        assert_eq!(state.bound.as_ref().unwrap().id, vm.id);
        state.events.push("start".into());
        state.vm.as_mut().unwrap().power_state = VmPowerState::Running;
        state.consumed = true;
        Ok(())
    }
    async fn guest_addresses(&self, _: &VmId) -> Result<Vec<GuestAddress>> {
        let state = self.0.lock().unwrap();
        let address = match state.vm.as_ref().map(|vm| vm.name.as_str()) {
            Some("idp01") => "192.0.2.11",
            Some("obs01") => "192.0.2.12",
            _ => "192.0.2.20",
        };
        Ok(vec![GuestAddress {
            address: address.parse().unwrap(),
            network_id: Some("network".into()),
        }])
    }
    async fn list_owned(&self, _: &DeploymentId) -> Result<Vec<ManagedVm>> {
        Ok(self.0.lock().unwrap().vm.clone().into_iter().collect())
    }
    async fn destroy_owned(&self, vm: &ManagedVm) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        assert_eq!(state.vm.as_ref().unwrap().id, vm.id);
        state.events.push("delete-vm".into());
        state.vm = None;
        Ok(())
    }
    async fn reconcile_human_access(&self, _: &[Membership], _: &[String]) -> Result<()> {
        Ok(())
    }
}
impl DnsBackend for Backend {
    async fn read_exact(&self, fqdn: &str) -> Result<Option<ManagedDnsRecord>> {
        Ok(self.0.lock().unwrap().dns.get(fqdn).cloned())
    }
    async fn upsert(
        &self,
        expected: Option<&ManagedDnsRecord>,
        desired: &ManagedDnsRecord,
    ) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        assert_eq!(expected, state.dns.get(&desired.fqdn));
        state.events.push("dns-upsert".into());
        state.dns.insert(desired.fqdn.clone(), desired.clone());
        Ok(())
    }
    async fn delete_exact(&self, expected: &ManagedDnsRecord) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        if state
            .dns
            .get(&expected.fqdn)
            .is_some_and(|actual| actual != expected)
        {
            return Err(Error::Conflict("DNS delete compare failed".into()));
        }
        state.events.push("delete-dns".into());
        state.dns.remove(&expected.fqdn);
        Ok(())
    }
    async fn resolves_to(&self, _: &str, _: IpAddr) -> Result<bool> {
        Ok(true)
    }
}
struct Infrastructure;
impl SecretInfrastructure for Infrastructure {
    async fn reconcile(&self, _: &Config) -> Result<()> {
        panic!("workload route must not deploy infrastructure")
    }
    async fn guest_public_config(&self, config: &Config) -> Result<GuestPublicConfig> {
        Ok(GuestPublicConfig {
            backend_addr: config.secrets.addr.clone(),
            ca_pem: "-----BEGIN CERTIFICATE-----\npublic\n-----END CERTIFICATE-----".into(),
            ssh_user_ca: "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA".into(),
            bootstrap_authorized_key: "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAA".into(),
            agent_archive_url: "https://releases.invalid/bao.tar.gz".into(),
            agent_archive_sha256: "a".repeat(64),
            guest_version: "0.1.0".into(),
            guest_archive_url: "https://github.com/nizarfadlan/xenkeep/releases/download/guest-v0.1.0/xenkeep-guest-v0.1.0-x86_64-unknown-linux-musl.tar.gz".into(),
            guest_archive_sha256: "752e09418cbd407f6113f47dcf07e9072d783bf308d67d487d3a0952a4c66b7b".into(),
            kv_mount: config.secrets.kv_mount.clone(),
            kv_prefix: config.secrets.kv_prefix.clone(),
            reload_services: vec![],
            reload_unit: None,
            management_user: config.management.user.clone(),
        })
    }
}
fn engine(backend: &Backend) -> SecretsEngine<Backend, Backend, Backend, Infrastructure> {
    SecretsEngine::new(
        VmDnsEngine::new(config(), backend.clone(), backend.clone()).unwrap(),
        backend.clone(),
        Infrastructure,
    )
}
async fn create(backend: &Backend) {
    let engine = engine(backend);
    let plan = engine
        .plan(Operation::CreateVm("app01".into()))
        .await
        .unwrap();
    engine.apply(plan).await.unwrap();
}
#[tokio::test]
async fn identity_reconcile_upserts_primary_and_public_alias_with_same_owner() {
    for include_bootstrap_admin in [false, true] {
        let backend = Backend::default();
        backend.0.lock().unwrap().include_bootstrap_admin = include_bootstrap_admin;
        let mut config = config();
        config.stages.idp = xenkeep_core::config::Enablement::Enabled;
        config.dns.gateway = Some("192.0.2.1".parse().unwrap());
        config.keycloak.public_host = "sso".into();
        let engine = SecretsEngine::new(
            VmDnsEngine::new(config, backend.clone(), backend.clone()).unwrap(),
            backend.clone(),
            Infrastructure,
        );
        let plan = engine.plan(Operation::Provision(Stage::Idp)).await.unwrap();
        assert!(engine.apply(plan).await.is_err());

        let state = backend.0.lock().unwrap();
        let primary = state.dns.get("idp01.test.invalid").unwrap();
        let alias = state.dns.get("sso.test.invalid").unwrap();
        assert_eq!(primary.address, "192.0.2.11".parse::<IpAddr>().unwrap());
        assert_eq!(primary.address, alias.address);
        assert_eq!(primary.vm_id, alias.vm_id);
        assert_eq!(primary.deployment, alias.deployment);
        assert_eq!(
            state
                .selected
                .iter()
                .any(|(_, path)| path == "tenant/keycloak/admin"),
            include_bootstrap_admin
        );
    }
}
fn destroy(purge: bool) -> Operation {
    Operation::DestroyVm {
        name: "app01".into(),
        purge_secrets: purge,
    }
}

#[tokio::test]
async fn enrollment_precedes_clone_binding_precedes_start_and_plans_stay_secret_safe() {
    let backend = Backend::default();
    let engine = engine(&backend);
    let plan = engine
        .plan(Operation::CreateVm("app01".into()))
        .await
        .unwrap();
    assert!(backend.0.lock().unwrap().events.is_empty());
    assert!(
        !serde_json::to_string(&plan)
            .unwrap()
            .contains("single-use-wrapper")
    );
    engine.apply(plan).await.unwrap();
    let state = backend.0.lock().unwrap();
    assert_eq!(
        &state.events[..5],
        &[
            "enroll",
            "clone-claim",
            "clone",
            "bind",
            "reconcile-handles"
        ]
    );
    assert!(
        state.events.iter().position(|e| e == "bind")
            < state.events.iter().position(|e| e == "start")
    );
    assert_eq!(
        state.selected,
        vec![("custom".into(), "tenant/vms/app01/db".into())]
    );
    assert!(state.cloud_init.contains("single-use-wrapper"));
    for forbidden in ["secretid-accessor", "login-accessor"] {
        assert!(!state.cloud_init.contains(forbidden));
    }
    let cloud: serde_yaml::Value = serde_yaml::from_str(&state.cloud_init).unwrap();
    assert!(
        cloud["ssh_keys"]["ed25519_private"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
    );
    assert!(
        cloud["ssh_keys"]["ed25519_public"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 ")
    );
}
#[tokio::test]
async fn retry_reuses_the_same_owned_vm_and_enrollment() {
    let backend = Backend::default();
    create(&backend).await;
    create(&backend).await;
    let state = backend.0.lock().unwrap();
    assert_eq!(state.creates, 1);
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| event.as_str() == "enroll")
            .count(),
        1
    );
}
#[tokio::test]
async fn destroy_revokes_distinct_handles_before_dns_vm_and_optional_purge() {
    let backend = Backend::default();
    create(&backend).await;
    backend.0.lock().unwrap().events.clear();
    let engine = engine(&backend);
    engine
        .apply(engine.plan(destroy(true)).await.unwrap())
        .await
        .unwrap();
    let state = backend.0.lock().unwrap();
    let tail = state
        .events
        .iter()
        .position(|event| event == "teardown")
        .unwrap();
    assert_eq!(
        &state.events[tail..],
        &[
            "teardown",
            "reconcile-handles",
            "wrapper",
            "secret-id",
            "login-token",
            "certificate",
            "delete-dns",
            "delete-vm",
            "complete",
            "purge"
        ]
    );
}
#[tokio::test]
async fn revocation_failure_preserves_vm_dns_and_retry_completes_without_purge() {
    let backend = Backend::default();
    create(&backend).await;
    backend.0.lock().unwrap().fail_token = true;
    let engine = engine(&backend);
    assert!(
        engine
            .apply(engine.plan(destroy(false)).await.unwrap())
            .await
            .is_err()
    );
    {
        let state = backend.0.lock().unwrap();
        assert!(state.vm.is_some() && !state.dns.is_empty());
        assert!(!state.events.iter().any(|event| event == "delete-vm"));
    }
    engine
        .apply(engine.plan(destroy(false)).await.unwrap())
        .await
        .unwrap();
    let state = backend.0.lock().unwrap();
    assert!(state.vm.is_none());
    assert!(!state.events.iter().any(|event| event == "purge"));
}
#[tokio::test]
async fn missing_xo_vm_resumes_tombstone_completion_and_purge() {
    let backend = Backend::default();
    create(&backend).await;
    backend.0.lock().unwrap().fail_complete = true;
    let engine = engine(&backend);
    assert!(
        engine
            .apply(engine.plan(destroy(true)).await.unwrap())
            .await
            .is_err()
    );
    assert!(backend.0.lock().unwrap().vm.is_none());
    engine
        .apply(engine.plan(destroy(true)).await.unwrap())
        .await
        .unwrap();
    assert!(
        backend
            .0
            .lock()
            .unwrap()
            .events
            .iter()
            .any(|event| event == "purge")
    );
}
#[tokio::test]
async fn sealed_backend_stops_before_any_revocation_or_deletion() {
    let backend = Backend::default();
    backend.0.lock().unwrap().sealed = true;
    assert!(matches!(
        revoke_machine(&backend, &VmId("vm".into())).await,
        Err(Error::Sealed(_))
    ));
    assert!(backend.0.lock().unwrap().events.is_empty());
}
#[tokio::test]
async fn wrong_creation_path_never_reaches_clone() {
    let backend = Backend::default();
    backend.0.lock().unwrap().wrong_path = true;
    let engine = engine(&backend);
    assert!(
        engine
            .apply(
                engine
                    .plan(Operation::CreateVm("app01".into()))
                    .await
                    .unwrap()
            )
            .await
            .is_err()
    );
    assert_eq!(backend.0.lock().unwrap().creates, 0);
}

#[tokio::test]
async fn explicit_pending_recovery_requires_no_live_vm_then_allows_a_fresh_clone() {
    let backend = Backend::default();
    backend.0.lock().unwrap().wrong_path = true;
    let engine = engine(&backend);
    assert!(
        engine
            .apply(
                engine
                    .plan(Operation::CreateVm("app01".into()))
                    .await
                    .unwrap()
            )
            .await
            .is_err()
    );
    engine
        .apply(
            engine
                .plan(Operation::EnrollVm("app01".into()))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    create(&backend).await;
    assert_eq!(backend.0.lock().unwrap().creates, 1);
    let rotation = engine
        .plan(Operation::EnrollVm("app01".into()))
        .await
        .unwrap();
    assert!(
        matches!(rotation.actions.as_slice(),[PlannedAction::RotateMachineCredential {vm}] if vm.id == VmId("xo-vm-uuid".into()))
    );
    engine.apply(rotation).await.unwrap();
    assert!(
        backend
            .0
            .lock()
            .unwrap()
            .events
            .iter()
            .any(|event| event == "rotate-credential")
    );
}

#[tokio::test]
async fn clone_response_loss_is_reconciled_by_marker_without_a_second_clone() {
    let backend = Backend::default();
    backend.0.lock().unwrap().lost_create = true;
    create(&backend).await;
    let state = backend.0.lock().unwrap();
    assert_eq!(state.creates, 1);
    assert!(state.uuid_bound);
    assert_eq!(
        state.vm.as_ref().unwrap().power_state,
        VmPowerState::Running
    );
}
#[tokio::test]
async fn ambiguous_clone_without_visible_marker_requires_explicit_pending_recovery() {
    let backend = Backend::default();
    {
        let mut state = backend.0.lock().unwrap();
        state.lost_create = true;
        state.hide_lost_create = true;
    }
    let engine = engine(&backend);
    assert!(
        engine
            .apply(
                engine
                    .plan(Operation::CreateVm("app01".into()))
                    .await
                    .unwrap()
            )
            .await
            .is_err()
    );
    assert!(
        engine
            .apply(
                engine
                    .plan(Operation::CreateVm("app01".into()))
                    .await
                    .unwrap()
            )
            .await
            .is_err()
    );
    assert_eq!(backend.0.lock().unwrap().creates, 1);
    engine
        .apply(
            engine
                .plan(Operation::EnrollVm("app01".into()))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    create(&backend).await;
    assert_eq!(backend.0.lock().unwrap().creates, 2);
}

#[tokio::test]
async fn binding_response_loss_repairs_uuid_ledger_before_starting() {
    let backend = Backend::default();
    backend.0.lock().unwrap().fail_bind = true;
    let engine = engine(&backend);
    assert!(
        engine
            .apply(
                engine
                    .plan(Operation::CreateVm("app01".into()))
                    .await
                    .unwrap()
            )
            .await
            .is_err()
    );
    {
        let state = backend.0.lock().unwrap();
        assert_eq!(
            state.vm.as_ref().unwrap().power_state,
            VmPowerState::Stopped
        );
        assert!(!state.uuid_bound);
    }
    create(&backend).await;
    let state = backend.0.lock().unwrap();
    assert_eq!(state.creates, 1);
    assert!(state.uuid_bound);
    assert_eq!(
        state
            .events
            .iter()
            .filter(|event| event.as_str() == "enroll")
            .count(),
        1
    );
}
