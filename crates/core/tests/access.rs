use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use xenkeep_core::{
    backend::{DashboardBackend, IdentityBackend, SecretBackend, VmBackend, VmInventoryEntry},
    *,
};

const TEST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn normalized_memberships_keep_only_managed_groups_and_require_unique_subjects() {
    let memberships = vec![
        Membership {
            subject_id: "subject-1".into(),
            username: "operator".into(),
            groups: vec!["infra-operators".into(), "unmanaged".into()],
        },
        Membership {
            subject_id: "subject-2".into(),
            username: "unassigned".into(),
            groups: vec!["unmanaged".into()],
        },
    ];
    let normalized = access::normalized(&memberships).unwrap();
    assert_eq!(
        normalized["subject-1"],
        BTreeSet::from(["infra-operators".into()])
    );
    assert!(normalized["subject-2"].is_empty());

    let duplicate = vec![memberships[0].clone(), memberships[0].clone()];
    assert!(matches!(
        access::normalized(&duplicate),
        Err(Error::Conflict(_))
    ));
    let missing_subject = [Membership {
        subject_id: String::new(),
        ..memberships[0].clone()
    }];
    assert!(matches!(
        access::normalized(&missing_subject),
        Err(Error::Conflict(_))
    ));
}

#[test]
fn changed_subjects_include_additions_removals_and_group_changes() {
    let previous = BTreeMap::from([
        (
            "subject-1".into(),
            BTreeSet::from(["infra-operators".into()]),
        ),
        ("subject-2".into(), BTreeSet::from(["infra-viewers".into()])),
    ]);
    let current = BTreeMap::from([
        ("subject-1".into(), BTreeSet::from(["infra-viewers".into()])),
        (
            "subject-3".into(),
            BTreeSet::from(["infra-operators".into()]),
        ),
    ]);
    assert_eq!(
        access::changed_subjects(&previous, &current),
        ["subject-1", "subject-2", "subject-3"]
    );
}

#[test]
fn ssh_signing_is_role_bounded_and_certificates_expire_within_eight_hours() {
    let operator = access::ssh_request("operator", "ops", TEST_KEY.into()).unwrap();
    assert_eq!(operator.principals, ["ops"]);
    assert_eq!(operator.ttl, Duration::from_secs(8 * 3600));
    assert!(matches!(
        access::ssh_request("operator", "root", TEST_KEY.into()),
        Err(Error::Forbidden(_))
    ));
    assert!(access::ssh_request("admin", "admin", TEST_KEY.into()).is_ok());
    assert!(access::ssh_request("admin", "root", TEST_KEY.into()).is_ok());
    assert!(matches!(
        access::ssh_request("admin", "ops", TEST_KEY.into()),
        Err(Error::Forbidden(_))
    ));
    assert!(matches!(
        access::ssh_request("viewer", "ops", TEST_KEY.into()),
        Err(Error::Forbidden(_))
    ));
    assert!(matches!(
        access::ssh_request("operator", "ops", "ssh-ed25519 !!!".into()),
        Err(Error::InvalidConfig(_))
    ));
}

#[derive(Default)]
struct AccessState {
    version: u64,
    fields: BTreeMap<String, Vec<u8>>,
    memberships: Vec<Membership>,
    tokens: Vec<HumanToken>,
    events: Vec<String>,
    xo_memberships: Vec<Membership>,
    dashboard_memberships: Vec<Membership>,
    changed: Vec<String>,
    fail_at: Option<&'static str>,
}

struct Backends(Mutex<AccessState>);

impl Backends {
    fn event(&self, stage: &str, detail: &str) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.events.push(format!("{stage}:{detail}"));
        if state.fail_at == Some(stage) {
            return Err(Error::Transport(format!("{stage} unavailable")));
        }
        Ok(())
    }
}

impl IdentityBackend for Backends {
    async fn reconcile_realm(&self, _: &RealmResources) -> Result<Vec<IdentitySecret>> {
        panic!("unexpected realm reconciliation")
    }
    async fn user_exists(&self, _: &str, _: &str) -> Result<bool> {
        panic!("unexpected user lookup")
    }
    async fn authoritative_memberships(&self, realm: &str) -> Result<Vec<Membership>> {
        assert_eq!(realm, "test");
        Ok(self.0.lock().unwrap().memberships.clone())
    }
    async fn logout_subject(&self, realm: &str, subject: &str) -> Result<()> {
        assert_eq!(realm, "test");
        self.event("logout", subject)
    }
}

impl SecretBackend for Backends {
    async fn kv_read(&self, path: &SecretPath) -> Result<Option<KvEntry>> {
        assert_eq!(path.path, "tenant/state/access");
        let state = self.0.lock().unwrap();
        Ok(Some(KvEntry {
            version: state.version,
            fields: state
                .fields
                .iter()
                .map(|(key, value)| (key.clone(), SecretValue::new(value.clone())))
                .collect(),
        }))
    }
    async fn kv_patch(
        &self,
        path: &SecretPath,
        expected: u64,
        fields: &BTreeMap<String, SecretValue>,
    ) -> Result<u64> {
        assert_eq!(path.path, "tenant/state/access");
        self.event("commit", "snapshot")?;
        let mut state = self.0.lock().unwrap();
        assert_eq!(state.version, expected);
        for (key, value) in fields {
            state
                .fields
                .insert(key.clone(), value.expose_at_transport_boundary().to_vec());
        }
        state.version += 1;
        Ok(state.version)
    }
    async fn human_tokens(&self) -> Result<Vec<HumanToken>> {
        Ok(self.0.lock().unwrap().tokens.clone())
    }
    async fn revoke_token(&self, accessor: &TokenAccessor) -> Result<()> {
        self.event("token", &accessor.0)
    }
    async fn seal_status(&self) -> Result<SealStatus> {
        panic!("unexpected seal status")
    }
    async fn bootstrap(&self, _: &BootstrapRequest) -> Result<BootstrapOutput> {
        panic!("unexpected bootstrap")
    }
    async fn unseal(&self, _: &SecretValue) -> Result<SealStatus> {
        panic!("unexpected unseal")
    }
    async fn find_machine_enrollment(&self, _: &str) -> Result<Option<MachineEnrollment>> {
        panic!("unexpected machine enrollment lookup")
    }
    async fn enroll_machine(&self, _: &EnrollmentRequest) -> Result<MachineEnrollment> {
        panic!("unexpected machine enrollment")
    }
    async fn begin_machine_creation(&self, _: &str) -> Result<()> {
        panic!("unexpected machine creation")
    }
    async fn cancel_pending_enrollment(&self, _: &str) -> Result<()> {
        panic!("unexpected enrollment cancellation")
    }
    async fn bind_machine(&self, _: &ManagedVm) -> Result<()> {
        panic!("unexpected machine binding")
    }
    async fn rotate_machine_secret_id(&self, _: &ManagedVm) -> Result<bool> {
        panic!("unexpected machine rotation")
    }
    async fn machine_vm_by_request_marker(&self, _: &str) -> Result<Option<ManagedVm>> {
        panic!("unexpected machine lookup")
    }
    async fn begin_teardown(&self, _: &VmId) -> Result<()> {
        panic!("unexpected teardown")
    }
    async fn machine_handles(&self, _: &VmId) -> Result<RevocationHandles> {
        panic!("unexpected machine handles")
    }
    async fn revoke_wrapping_token(&self, _: &WrappingTokenAccessor) -> Result<()> {
        panic!("unexpected wrapping token revocation")
    }
    async fn revoke_secret_id(&self, _: &VmId, _: &SecretIdAccessor) -> Result<()> {
        panic!("unexpected secret ID revocation")
    }
    async fn revoke_certificate(&self, _: &CertificateSerial) -> Result<()> {
        panic!("unexpected certificate revocation")
    }
    async fn complete_teardown(&self, _: &VmId) -> Result<()> {
        panic!("unexpected teardown completion")
    }
    async fn sign_certificate(&self, _: &CertificateRequest) -> Result<IssuedCertificate> {
        panic!("unexpected certificate signing")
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
    async fn purge_application_secrets(&self, _: &VmId) -> Result<()> {
        panic!("unexpected purge")
    }
}

impl VmBackend for Backends {
    async fn reconcile_human_access(
        &self,
        memberships: &[Membership],
        changed: &[String],
    ) -> Result<()> {
        self.event("xo", "access")?;
        let mut state = self.0.lock().unwrap();
        state.xo_memberships = memberships.to_vec();
        state.changed = changed.to_vec();
        Ok(())
    }
    async fn resolve_inventory(&self, _: &InventorySelection) -> Result<ResolvedInventory> {
        panic!("unexpected inventory resolution")
    }
    async fn check_capabilities(
        &self,
        _: &ResolvedInventory,
        _: &[VmCapability],
    ) -> Result<CapabilityEvidence> {
        panic!("unexpected capability check")
    }
    async fn find_by_name(&self, _: &str, _: &str) -> Result<Vec<VmInventoryEntry>> {
        panic!("unexpected VM name lookup")
    }
    async fn find_by_request(&self, _: &Ownership) -> Result<Vec<ManagedVm>> {
        panic!("unexpected VM request lookup")
    }
    async fn create_stopped(&self, _: &CreateVmRequest) -> Result<ManagedVm> {
        panic!("unexpected VM creation")
    }
    async fn start(&self, _: &ManagedVm) -> Result<()> {
        panic!("unexpected VM start")
    }
    async fn guest_addresses(&self, _: &VmId) -> Result<Vec<GuestAddress>> {
        panic!("unexpected guest addresses")
    }
    async fn list_owned(&self, _: &DeploymentId) -> Result<Vec<ManagedVm>> {
        panic!("unexpected VM listing")
    }
    async fn destroy_owned(&self, _: &ManagedVm) -> Result<()> {
        panic!("unexpected VM destruction")
    }
}

impl DashboardBackend for Backends {
    async fn reconcile_human_access(
        &self,
        memberships: &[Membership],
        changed: &[String],
    ) -> Result<()> {
        self.event("dashboard", "access")?;
        let mut state = self.0.lock().unwrap();
        assert_eq!(changed, state.changed);
        state.dashboard_memberships = memberships.to_vec();
        Ok(())
    }
}

fn access_config() -> Config {
    serde_yaml::from_str(r#"
xo: {url: 'https://xo.invalid', token_path: tenant/login/xo, pool: pool, template: debian, network: management, sr: local}
dns: {zone: test.invalid, cidr: 192.0.2.0/24, resolver: 192.0.2.10}
secrets: {addr: 'https://bao.invalid:8200', kv_mount: custom, kv_prefix: tenant}
management: {user: operator, identity_ref: 'keyring:test', known_hosts: unused}
infra: {host: infra01, address: 192.0.2.10, profile: small}
keycloak: {host: idp01, address: 192.0.2.11, profile: small, realm: test}
observability: {host: obs01, address: 192.0.2.12, profile: small}
profiles: {small: {vcpu: 1, memory_gb: 1, disk_gb: 8}}
vms: []
stages: {infra: none, idp: none, oidc: none}
"#).unwrap()
}

fn access_backends() -> Backends {
    let previous = serde_json::json!({
        "changed": ["infra-operators"],
        "removed": ["infra-operators"],
        "stable": ["infra-viewers"],
        "unassigned": []
    });
    Backends(Mutex::new(AccessState {
        version: 1,
        fields: BTreeMap::from([
            ("memberships".into(), serde_json::to_vec(&previous).unwrap()),
            (
                "usernames".into(),
                br#"{"changed":"operator","removed":"former","stable":"viewer","unassigned":"outsider"}"#.to_vec(),
            ),
            ("last_success".into(), b"1000".to_vec()),
            ("unrelated".into(), b"preserved".to_vec()),
        ]),
        memberships: vec![
            Membership {
                subject_id: "changed".into(),
                username: "operator".into(),
                groups: vec!["infra-viewers".into(), "unmanaged".into()],
            },
            Membership {
                subject_id: "stable".into(),
                username: "viewer".into(),
                groups: vec!["infra-viewers".into()],
            },
            Membership {
                subject_id: "unassigned".into(),
                username: "outsider".into(),
                groups: vec!["unmanaged".into()],
            },
        ],
        tokens: ["changed", "removed", "stable", "unassigned", "unknown"]
            .into_iter()
            .map(|subject| HumanToken {
                accessor: TokenAccessor(subject.into()),
                subject_id: subject.into(),
            })
            .collect(),
        ..AccessState::default()
    }))
}

#[tokio::test]
async fn reconciliation_revokes_changed_and_removed_access_before_recording_success() {
    let backends = access_backends();
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    access::reconcile_access(&access_config(), &backends, &backends, &backends, &backends)
        .await
        .unwrap();
    let state = backends.0.lock().unwrap();
    assert_eq!(
        state.events,
        [
            "logout:changed",
            "logout:removed",
            "token:changed",
            "token:removed",
            "token:unassigned",
            "token:unknown",
            "xo:access",
            "dashboard:access",
            "commit:snapshot"
        ]
    );
    assert_eq!(state.changed, ["changed", "removed"]);
    assert_eq!(state.xo_memberships, state.dashboard_memberships);
    let removed = state
        .xo_memberships
        .iter()
        .find(|member| member.subject_id == "removed")
        .unwrap();
    assert_eq!(removed.username, "former");
    assert!(removed.groups.is_empty());
    let stored: serde_json::Value = serde_json::from_slice(&state.fields["memberships"]).unwrap();
    assert_eq!(
        stored,
        serde_json::json!({
            "changed": ["infra-viewers"], "stable": ["infra-viewers"], "unassigned": []
        })
    );
    let usernames: serde_json::Value = serde_json::from_slice(&state.fields["usernames"]).unwrap();
    assert_eq!(
        usernames,
        serde_json::json!({
            "changed": "operator", "stable": "viewer", "unassigned": "outsider"
        })
    );
    let last_success: u64 = std::str::from_utf8(&state.fields["last_success"])
        .unwrap()
        .parse()
        .unwrap();
    assert!(last_success >= before);
    assert_eq!(state.fields["unrelated"], b"preserved");
    assert_eq!(state.version, 2);
}

#[tokio::test]
async fn failed_enforcement_or_snapshot_write_preserves_revocations_for_retry() {
    for stage in ["logout", "token", "xo", "dashboard", "commit"] {
        let backends = access_backends();
        let previous = {
            let mut state = backends.0.lock().unwrap();
            state.fail_at = Some(stage);
            state.fields.clone()
        };
        assert!(matches!(
            access::reconcile_access(&access_config(), &backends, &backends, &backends, &backends)
                .await,
            Err(Error::Transport(_))
        ));
        {
            let mut state = backends.0.lock().unwrap();
            assert_eq!(state.fields, previous, "{stage}");
            assert_eq!(state.version, 1, "{stage}");
            state.fail_at = None;
            state.events.clear();
        }
        access::reconcile_access(&access_config(), &backends, &backends, &backends, &backends)
            .await
            .unwrap();
        let state = backends.0.lock().unwrap();
        assert_eq!(state.changed, ["changed", "removed"], "{stage}");
        assert!(
            state
                .dashboard_memberships
                .iter()
                .any(|member| member.subject_id == "removed" && member.groups.is_empty()),
            "{stage}"
        );
        assert_ne!(state.fields["last_success"], b"1000");
    }
}

#[tokio::test]
async fn legacy_snapshot_without_usernames_still_revokes_subject_sessions_and_tokens() {
    let backends = access_backends();
    backends.0.lock().unwrap().fields.remove("usernames");
    access::reconcile_access(&access_config(), &backends, &backends, &backends, &backends)
        .await
        .unwrap();
    let state = backends.0.lock().unwrap();
    assert!(state.events.contains(&"logout:removed".into()));
    assert!(state.events.contains(&"token:removed".into()));
    assert!(
        state
            .xo_memberships
            .iter()
            .all(|member| member.subject_id != "removed")
    );
    let usernames: serde_json::Value = serde_json::from_slice(&state.fields["usernames"]).unwrap();
    assert_eq!(usernames["changed"], "operator");
    assert!(usernames.get("removed").is_none());
}

#[tokio::test]
async fn malformed_access_snapshot_stops_before_any_remote_mutation() {
    for key in ["memberships", "usernames"] {
        let backends = access_backends();
        backends
            .0
            .lock()
            .unwrap()
            .fields
            .insert(key.into(), b"invalid".to_vec());
        assert!(matches!(
            access::reconcile_access(&access_config(), &backends, &backends, &backends, &backends)
                .await,
            Err(Error::Conflict(_))
        ));
        let state = backends.0.lock().unwrap();
        assert!(state.events.is_empty());
        assert_eq!(state.fields["last_success"], b"1000");
    }
}
