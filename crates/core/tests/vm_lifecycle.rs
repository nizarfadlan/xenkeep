use std::{
    collections::BTreeMap,
    io::Write,
    net::IpAddr,
    process::{Command, Stdio},
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tempfile::TempDir;
use xenkeep_core::{
    backend::{DnsBackend, VmBackend, VmInventoryEntry},
    config::{Enablement, Profile, RaftMember, TransitConfig, UnsealMode},
    engine::VmDnsEngine,
    *,
};

fn config() -> Config {
    let mut config: Config = serde_yaml::from_str(r#"
xo: {url: 'https://xo.invalid', token_path: xenkeep/login/xo, pool: test-pool, template: debian, network: management, sr: local}
dns: {zone: test.invalid, cidr: 192.0.2.0/24, resolver: 192.0.2.10, gateway: 192.0.2.1}
secrets: {addr: 'https://bao.invalid:8200'}
management: {user: operator, identity_ref: 'keyring:test-ssh', known_hosts: unused}
infra: {host: infra01, address: 192.0.2.10, profile: small}
keycloak: {host: idp01, address: 192.0.2.11, profile: small}
observability: {host: obs01, address: 192.0.2.12, profile: small}
profiles: {small: {vcpu: 1, memory_gb: 1, disk_gb: 8}}
vms: [{name: app01, profile: small}, {name: off01, profile: small, enabled: none}]
stages: {infra: none, idp: none, oidc: none}
"#).unwrap();
    static HOSTS_DIR: LazyLock<TempDir> = LazyLock::new(|| tempfile::tempdir().unwrap());
    static NEXT_HOSTS: AtomicUsize = AtomicUsize::new(0);
    config.management.known_hosts = HOSTS_DIR.path().join(format!(
        "known_hosts-{}",
        NEXT_HOSTS.fetch_add(1, Ordering::Relaxed)
    ));
    config
}

#[derive(Default)]
struct VmState {
    entries: Vec<VmInventoryEntry>,
    writes: usize,
    creates: usize,
    lost_create: bool,
    unsupported: bool,
    shared_disk: bool,
    addresses: Vec<GuestAddress>,
    cloud_init: Option<String>,
    network_config: Option<String>,
}
#[derive(Clone, Default)]
struct Vm(Arc<Mutex<VmState>>);
impl VmBackend for Vm {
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
        if self.0.lock().unwrap().unsupported {
            return Err(Error::UnsupportedCapability(
                "transactional ownership".into(),
            ));
        }
        Ok(CapabilityEvidence {
            swagger_digest: "fixture-digest".into(),
        })
    }
    async fn find_by_name(&self, _: &str, name: &str) -> Result<Vec<VmInventoryEntry>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .entries
            .iter()
            .filter(|entry| entry.name == name)
            .cloned()
            .collect())
    }
    async fn find_by_request(&self, ownership: &Ownership) -> Result<Vec<ManagedVm>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .entries
            .iter()
            .filter_map(|entry| entry.managed.as_ref())
            .filter(|vm| &vm.ownership == ownership)
            .cloned()
            .collect())
    }
    async fn create_stopped(&self, request: &CreateVmRequest) -> Result<ManagedVm> {
        let mut state = self.0.lock().unwrap();
        state.writes += 1;
        state.creates += 1;
        state.cloud_init = Some(
            String::from_utf8(request.cloud_init.expose_at_transport_boundary().to_vec()).unwrap(),
        );
        state.network_config = request.network_config.clone();
        let vm = ManagedVm {
            id: VmId(format!("vm-{}", state.creates)),
            name: request.name.clone(),
            ownership: request.ownership.clone(),
            resources: request.resources.clone(),
            power_state: VmPowerState::Stopped,
        };
        state.entries.push(VmInventoryEntry {
            id: vm.id.clone(),
            name: vm.name.clone(),
            managed: Some(vm.clone()),
        });
        if std::mem::take(&mut state.lost_create) {
            return Err(Error::AmbiguousOutcome("create response lost".into()));
        }
        Ok(vm)
    }
    async fn start(&self, vm: &ManagedVm) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.writes += 1;
        let entry = state
            .entries
            .iter_mut()
            .find(|entry| entry.id == vm.id)
            .unwrap();
        entry.managed.as_mut().unwrap().power_state = VmPowerState::Running;
        Ok(())
    }
    async fn guest_addresses(&self, _: &VmId) -> Result<Vec<GuestAddress>> {
        Ok(self.0.lock().unwrap().addresses.clone())
    }
    async fn list_owned(&self, deployment: &DeploymentId) -> Result<Vec<ManagedVm>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .entries
            .iter()
            .filter_map(|entry| entry.managed.as_ref())
            .filter(|vm| &vm.ownership.deployment == deployment)
            .cloned()
            .collect())
    }
    async fn destroy_owned(&self, vm: &ManagedVm) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        if state.shared_disk {
            return Err(Error::Forbidden("shared disk".into()));
        }
        let entry = state
            .entries
            .iter()
            .find(|entry| entry.id == vm.id)
            .unwrap();
        if entry.managed.as_ref() != Some(vm) {
            return Err(Error::Conflict("ownership changed".into()));
        }
        state.writes += 1;
        state.entries.retain(|entry| entry.id != vm.id);
        Ok(())
    }
    async fn reconcile_human_access(&self, _: &[Membership], _: &[String]) -> Result<()> {
        Ok(())
    }
}
#[derive(Default)]
struct DnsState {
    records: BTreeMap<String, ManagedDnsRecord>,
    writes: usize,
    guest_calls: usize,
    fail_once: bool,
    resolves: bool,
}
#[derive(Clone, Default)]
struct Dns(Arc<Mutex<DnsState>>);
impl DnsBackend for Dns {
    async fn read_exact(&self, fqdn: &str) -> Result<Option<ManagedDnsRecord>> {
        let mut state = self.0.lock().unwrap();
        state.guest_calls += 1;
        Ok(state.records.get(fqdn).cloned())
    }
    async fn upsert(
        &self,
        expected: Option<&ManagedDnsRecord>,
        desired: &ManagedDnsRecord,
    ) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.guest_calls += 1;
        if std::mem::take(&mut state.fail_once) {
            return Err(Error::Transport("DNS temporarily unavailable".into()));
        }
        if state.records.get(&desired.fqdn) != expected {
            return Err(Error::Conflict("DNS compare failed".into()));
        }
        state.writes += 1;
        state.records.insert(desired.fqdn.clone(), desired.clone());
        Ok(())
    }
    async fn delete_exact(&self, expected: &ManagedDnsRecord) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.guest_calls += 1;
        if let Some(actual) = state.records.get(&expected.fqdn)
            && actual != expected
        {
            return Err(Error::Conflict("DNS delete compare failed".into()));
        }
        state.writes += 1;
        state.records.remove(&expected.fqdn);
        Ok(())
    }
    async fn resolves_to(&self, _: &str, _: IpAddr) -> Result<bool> {
        Ok(self.0.lock().unwrap().resolves)
    }
}

fn guest(address: &str, network: Option<&str>) -> GuestAddress {
    GuestAddress {
        address: address.parse().unwrap(),
        network_id: network.map(str::to_owned),
    }
}
fn setup() -> (VmDnsEngine<Vm, Dns>, Vm, Dns) {
    let vm = Vm::default();
    vm.0.lock().unwrap().addresses = vec![guest("192.0.2.20", Some("network"))];
    let dns = Dns::default();
    dns.0.lock().unwrap().resolves = true;
    (engine(config(), vm.clone(), dns.clone()), vm, dns)
}
fn engine(config: Config, vm: Vm, dns: Dns) -> VmDnsEngine<Vm, Dns> {
    VmDnsEngine::new(config, vm, dns).unwrap()
        .with_bootstrap_public_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFc9iXQnDxVVlMvJfG2OhLjV9zTGRYezcKzaaaabbbbb fixture".into()).unwrap()
        .with_timing(Duration::from_millis(100), Duration::from_millis(1))
}
async fn create(engine: &VmDnsEngine<Vm, Dns>) -> Result<Report> {
    engine
        .apply(engine.plan(Operation::CreateVm("app01".into())).await?)
        .await
}

#[tokio::test]
async fn dry_run_has_no_writes_guest_calls_or_credentials() {
    let (engine, vm, dns) = setup();
    let plan = engine
        .plan(Operation::CreateVm("app01".into()))
        .await
        .unwrap();
    assert_eq!(vm.0.lock().unwrap().writes, 0);
    assert_eq!(dns.0.lock().unwrap().guest_calls, 0);
    let public = serde_json::to_string(&plan).unwrap();
    assert!(!public.contains("ssh-ed25519"));
    assert_eq!(
        plan.capability_evidence.unwrap().swagger_digest,
        "fixture-digest"
    );
}

#[tokio::test]
async fn retry_repairs_dns_without_duplicate_even_after_create_response_loss() {
    let (engine, vm, dns) = setup();
    vm.0.lock().unwrap().lost_create = true;
    dns.0.lock().unwrap().fail_once = true;
    let first = create(&engine).await.unwrap();
    assert_eq!(first.resources[0].status, ResourceStatus::Degraded);
    let second = create(&engine).await.unwrap();
    assert_eq!(second.resources[0].status, ResourceStatus::Ready);
    assert_eq!(first.resources[0].vm_id, second.resources[0].vm_id);
    assert_eq!(vm.0.lock().unwrap().creates, 1);
}

#[tokio::test]
async fn foreign_and_ambiguous_names_and_resource_drift_fail_closed() {
    let (engine, vm, _) = setup();
    let foreign = VmInventoryEntry {
        id: VmId("foreign".into()),
        name: "app01".into(),
        managed: None,
    };
    vm.0.lock().unwrap().entries.push(foreign.clone());
    assert!(matches!(
        engine.plan(Operation::CreateVm("app01".into())).await,
        Err(Error::Forbidden(_))
    ));
    vm.0.lock().unwrap().entries.push(foreign);
    assert!(matches!(
        engine.plan(Operation::CreateVm("app01".into())).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(vm.0.lock().unwrap().writes, 0);
    vm.0.lock().unwrap().entries.clear();
    create(&engine).await.unwrap();
    vm.0.lock().unwrap().entries[0]
        .managed
        .as_mut()
        .unwrap()
        .resources
        .vcpus += 1;
    assert!(matches!(create(&engine).await, Err(Error::Conflict(_))));
    assert_eq!(vm.0.lock().unwrap().creates, 1);
}

#[tokio::test]
async fn unsupported_capability_and_disabled_workload_stop_before_write() {
    let (engine, vm, dns) = setup();
    assert!(matches!(
        engine.plan(Operation::CreateVm("off01".into())).await,
        Err(Error::Forbidden(_))
    ));
    vm.0.lock().unwrap().unsupported = true;
    assert!(matches!(
        create(&engine).await,
        Err(Error::UnsupportedCapability(_))
    ));
    assert_eq!(vm.0.lock().unwrap().writes, 0);
    assert_eq!(dns.0.lock().unwrap().guest_calls, 0);
}

#[tokio::test]
async fn address_selection_uses_cidr_then_network_identity_or_conflicts() {
    let (engine, vm, dns) = setup();
    vm.0.lock().unwrap().addresses = vec![
        guest("198.51.100.2", Some("network")),
        guest("192.0.2.21", Some("other")),
        guest("192.0.2.20", Some("network")),
    ];
    create(&engine).await.unwrap();
    assert_eq!(
        dns.0.lock().unwrap().records["app01.test.invalid"].address,
        "192.0.2.20".parse::<IpAddr>().unwrap()
    );
    vm.0.lock()
        .unwrap()
        .addresses
        .push(guest("192.0.2.22", Some("network")));
    assert!(matches!(create(&engine).await, Err(Error::Conflict(_))));
    vm.0.lock().unwrap().addresses = vec![guest("198.51.100.2", Some("network"))];
    assert!(matches!(create(&engine).await, Err(Error::Timeout(_))));
    assert_eq!(vm.0.lock().unwrap().creates, 1);
}

#[tokio::test]
async fn dns_timeout_preserves_uuid_and_vm_for_resumption() {
    let (engine, vm, dns) = setup();
    dns.0.lock().unwrap().resolves = false;
    let Err(Error::Timeout(context)) = create(&engine).await else {
        panic!("expected timeout");
    };
    assert!(context.contains("vm-1"));
    dns.0.lock().unwrap().resolves = true;
    assert_eq!(
        create(&engine).await.unwrap().resources[0].vm_id,
        Some(VmId("vm-1".into()))
    );
    assert_eq!(vm.0.lock().unwrap().creates, 1);
}

#[tokio::test]
async fn destroy_guards_dns_ownership_shared_disks_and_protected_hosts() {
    let (engine, vm, dns) = setup();
    create(&engine).await.unwrap();
    for name in ["infra01", "idp01", "obs01"] {
        assert!(matches!(
            engine
                .plan(Operation::DestroyVm {
                    name: name.into(),
                    purge_secrets: false
                })
                .await,
            Err(Error::Forbidden(_))
        ));
    }
    let operation = Operation::DestroyVm {
        name: "app01".into(),
        purge_secrets: false,
    };
    let plan = engine.plan(operation.clone()).await.unwrap();
    dns.0
        .lock()
        .unwrap()
        .records
        .get_mut("app01.test.invalid")
        .unwrap()
        .vm_id = VmId("foreign".into());
    assert!(matches!(engine.apply(plan).await, Err(Error::Conflict(_))));
    assert_eq!(vm.0.lock().unwrap().entries.len(), 1);
    dns.0
        .lock()
        .unwrap()
        .records
        .get_mut("app01.test.invalid")
        .unwrap()
        .vm_id = VmId("vm-1".into());
    vm.0.lock().unwrap().shared_disk = true;
    assert!(matches!(
        engine
            .apply(engine.plan(operation.clone()).await.unwrap())
            .await,
        Err(Error::Forbidden(_))
    ));
    assert_eq!(vm.0.lock().unwrap().entries.len(), 1);
    vm.0.lock().unwrap().shared_disk = false;
    engine
        .apply(engine.plan(operation.clone()).await.unwrap())
        .await
        .unwrap();
    engine
        .apply(engine.plan(operation).await.unwrap())
        .await
        .unwrap();
    assert!(vm.0.lock().unwrap().entries.is_empty());
    assert!(dns.0.lock().unwrap().records.is_empty());
}

#[tokio::test]
async fn destroy_refuses_replacement_with_same_owned_name_after_planning() {
    let (engine, vm, dns) = setup();
    create(&engine).await.unwrap();
    let plan = engine
        .plan(Operation::DestroyVm {
            name: "app01".into(),
            purge_secrets: false,
        })
        .await
        .unwrap();
    {
        let mut state = vm.0.lock().unwrap();
        state.entries[0].id = VmId("replacement".into());
        state.entries[0].managed.as_mut().unwrap().id = VmId("replacement".into());
    }
    dns.0
        .lock()
        .unwrap()
        .records
        .get_mut("app01.test.invalid")
        .unwrap()
        .vm_id = VmId("replacement".into());
    assert!(matches!(engine.apply(plan).await, Err(Error::Conflict(_))));
    assert_eq!(
        vm.0.lock().unwrap().entries[0].id,
        VmId("replacement".into())
    );
    assert_eq!(
        dns.0.lock().unwrap().records["app01.test.invalid"].vm_id,
        VmId("replacement".into())
    );
}

#[tokio::test]
async fn up_skips_disabled_and_infra_bootstrap_is_dns_only() {
    let (_, vm, dns) = setup();
    let engine = engine(config(), vm.clone(), dns.clone());
    let report = engine
        .apply(engine.plan(Operation::Up).await.unwrap())
        .await
        .unwrap();
    assert!(
        report
            .resources
            .iter()
            .any(|r| r.name == "off01" && r.status == ResourceStatus::Skipped)
    );
    assert!(
        !vm.0
            .lock()
            .unwrap()
            .entries
            .iter()
            .any(|entry| entry.name == "off01")
    );
    let mut config = config();
    config.stages.infra = Enablement::Enabled;
    vm.0.lock().unwrap().addresses = vec![guest("192.0.2.10", Some("network"))];
    let known_hosts = config.management.known_hosts.clone();
    let infra = self::engine(config, vm.clone(), dns);
    infra
        .apply(
            infra
                .plan(Operation::Provision(Stage::Infra))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    let state = vm.0.lock().unwrap();
    let cloud: serde_yaml::Value =
        serde_yaml::from_str(state.cloud_init.as_ref().unwrap()).unwrap();
    assert_eq!(cloud["ssh_deletekeys"].as_bool(), Some(false));
    assert!(cloud.get("ssh_genkeytypes").is_none());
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
    let network: serde_yaml::Value =
        serde_yaml::from_str(state.network_config.as_deref().unwrap()).unwrap();
    assert_eq!(
        network["ethernets"]["primary"]["addresses"][0],
        "192.0.2.10/24"
    );
    assert_eq!(
        network["ethernets"]["primary"]["routes"][0]["via"],
        "192.0.2.1"
    );
    assert_eq!(
        network["ethernets"]["primary"]["nameservers"]["addresses"][0],
        "192.0.2.10"
    );
    assert_eq!(
        network["ethernets"]["primary"]["nameservers"]["search"][0],
        "test.invalid"
    );
    let files = cloud["write_files"].as_sequence().unwrap();
    let paths: Vec<_> = files
        .iter()
        .map(|file| file["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"/etc/systemd/system/coredns.service"));
    assert!(
        !paths
            .iter()
            .any(|path| path.contains("openbao") || path.contains("vault"))
    );
    let bootstrap = files
        .iter()
        .find(|file| file["path"].as_str() == Some("/etc/xenkeep/bootstrap.json"))
        .unwrap();
    let settings: serde_json::Value =
        serde_json::from_str(bootstrap["content"].as_str().unwrap()).unwrap();
    assert!(settings.get("address").is_none());
    let pinned = std::fs::read_to_string(&known_hosts).unwrap();
    assert!(
        pinned
            .lines()
            .any(|line| line.starts_with("infra01.test.invalid ssh-ed25519 "))
    );
}

#[tokio::test]
async fn raft_members_are_planned_and_created_with_static_infra_resources() {
    let mut config = config();
    config.stages.infra = Enablement::Enabled;
    config.infra.profile = "raft".into();
    config.profiles.insert(
        "raft".into(),
        Profile {
            vcpu: 2,
            memory_gb: 2,
            disk_gb: 20,
        },
    );
    config.secrets.host = "infra01".into();
    config.secrets.unseal = UnsealMode::Transit;
    config.secrets.transit = Some(TransitConfig {
        addr: "https://transit.invalid:8200".into(),
        mount: "transit".into(),
        key: "xenkeep".into(),
        token_ref: "keyring:transit".into(),
        ca_bundle: None,
    });
    config.secrets.raft.members = vec![
        RaftMember {
            host: "infra01".into(),
            address: "192.0.2.10".parse().unwrap(),
        },
        RaftMember {
            host: "bao02".into(),
            address: "192.0.2.13".parse().unwrap(),
        },
        RaftMember {
            host: "bao03".into(),
            address: "192.0.2.14".parse().unwrap(),
        },
    ];
    let known_hosts = config.management.known_hosts.clone();
    let vm = Vm::default();
    vm.0.lock().unwrap().addresses = vec![
        guest("192.0.2.10", Some("network")),
        guest("192.0.2.13", Some("network")),
        guest("192.0.2.14", Some("network")),
    ];
    let dns = Dns::default();
    dns.0.lock().unwrap().resolves = true;
    let engine = engine(config, vm.clone(), dns);
    let plan = engine
        .plan(Operation::Provision(Stage::Infra))
        .await
        .unwrap();
    let names: Vec<_> = plan
        .actions
        .iter()
        .filter_map(|action| match action {
            PlannedAction::ReconcileVm { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names, ["infra01", "bao02", "bao03"]);
    assert!(matches!(
        engine
            .plan(Operation::DestroyVm {
                name: "bao02".into(),
                purge_secrets: false,
            })
            .await,
        Err(Error::Forbidden(_))
    ));
    engine.apply(plan).await.unwrap();
    let state = vm.0.lock().unwrap();
    assert_eq!(state.entries.len(), 3);
    let expected_resources = VmResources {
        vcpus: 2,
        memory_bytes: 2 * 1024 * 1024 * 1024,
        disk_bytes: 20 * 1024 * 1024 * 1024,
    };
    assert!(
        state
            .entries
            .iter()
            .all(|entry| { entry.managed.as_ref().unwrap().resources == expected_resources })
    );
    let network: serde_yaml::Value =
        serde_yaml::from_str(state.network_config.as_deref().unwrap()).unwrap();
    assert_eq!(
        network["ethernets"]["primary"]["addresses"][0],
        "192.0.2.14/24"
    );
    let cloud: serde_yaml::Value =
        serde_yaml::from_str(state.cloud_init.as_ref().unwrap()).unwrap();
    let files = cloud["write_files"].as_sequence().unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["path"], "/usr/local/sbin/xenkeep-openbao-install");
    assert!(cloud["runcmd"].as_sequence().unwrap().is_empty());
    assert!(
        cloud["users"][0]["sudo"]
            .as_str()
            .unwrap()
            .contains("xenkeep-openbao-install")
    );
    assert!(
        !cloud["users"][0]["sudo"]
            .as_str()
            .unwrap()
            .contains("dns-manager")
    );
    assert!(
        !files
            .iter()
            .any(|file| file["path"].as_str().unwrap().contains("coredns"))
    );
    let pinned = std::fs::read_to_string(known_hosts).unwrap();
    assert!(
        pinned
            .lines()
            .any(|line| line.starts_with("bao03.test.invalid ssh-ed25519 "))
    );
}

#[tokio::test]
async fn infra_requires_stable_address_on_confirmed_management_network() {
    let (_, vm, dns) = setup();
    let mut config = config();
    config.stages.infra = Enablement::Enabled;
    let infra = engine(config, vm.clone(), dns.clone());
    vm.0.lock().unwrap().addresses = vec![
        guest("192.0.2.10", None),
        guest("192.0.2.11", Some("network")),
    ];
    let plan = infra
        .plan(Operation::Provision(Stage::Infra))
        .await
        .unwrap();
    let Err(Error::Timeout(message)) = infra.apply(plan).await else {
        panic!("stable NIC identity must be confirmed");
    };
    assert!(message.contains("vm-1"));
    assert!(dns.0.lock().unwrap().records.is_empty());
    vm.0.lock().unwrap().addresses = vec![
        guest("192.0.2.10", Some("network")),
        guest("192.0.2.11", Some("network")),
    ];
    infra
        .apply(
            infra
                .plan(Operation::Provision(Stage::Infra))
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        dns.0.lock().unwrap().records["infra01.test.invalid"].address,
        "192.0.2.10".parse::<IpAddr>().unwrap()
    );
    assert_eq!(vm.0.lock().unwrap().creates, 1);
}

#[tokio::test]
async fn status_marks_missing_required_workloads_degraded() {
    let (engine, _, _) = setup();
    let status = engine
        .apply(engine.plan(Operation::Status).await.unwrap())
        .await
        .unwrap();
    assert!(
        status.resources.iter().any(|r| r.name == "app01"
            && r.status == ResourceStatus::Degraded
            && r.vm_id.is_none())
    );
    assert!(
        status
            .resources
            .iter()
            .any(|r| r.name == "off01" && r.status == ResourceStatus::Skipped)
    );
}

fn helper(path: &std::path::Path, request: serde_json::Value) -> std::process::Output {
    helper_with_scope(path, request, "test.invalid", "192.0.2.0/24")
}
fn helper_with_scope(
    path: &std::path::Path,
    request: serde_json::Value,
    zone: &str,
    cidr: &str,
) -> std::process::Output {
    let mut child = Command::new("sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/dns-manager.sh"
        ))
        .arg("--hosts-file")
        .arg(path)
        .arg("--zone")
        .arg(zone)
        .arg("--cidr")
        .arg(cidr)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}
fn record(name: &str, address: &str, vm: &str) -> serde_json::Value {
    serde_json::json!({"fqdn":name,"address":address,"vm_id":vm,"deployment":"test-deployment"})
}

#[test]
fn dns_manager_concurrent_writers_preserve_foreign_content_and_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("hosts");
    let foreign = b"# foreign comment\n192.0.2.80 foreign.test.invalid other.test.invalid\n";
    std::fs::write(&path, foreign).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let first_path = path.clone();
    let first = std::thread::spawn(move || {
        helper(
            &first_path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("a.test.invalid","192.0.2.20","vm-a")}),
        )
    });
    let second_path = path.clone();
    let second = std::thread::spawn(move || {
        helper(
            &second_path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("b.test.invalid","192.0.2.21","vm-b")}),
        )
    });
    for result in [first.join().unwrap(), second.join().unwrap()] {
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.starts_with(std::str::from_utf8(foreign).unwrap()));
    assert!(text.contains("a.test.invalid"));
    assert!(text.contains("b.test.invalid"));
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn dns_manager_invalid_foreign_and_stale_delete_requests_never_mutate() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("hosts");
    std::fs::write(&path, "192.0.2.80 foreign.test.invalid\n").unwrap();
    for desired in [
        record("bad;touch.test.invalid", "192.0.2.20", "vm-a"),
        record("a.test.invalid", "999.2.3.4", "vm-a"),
        record("foreign.test.invalid", "192.0.2.20", "vm-a"),
        record("a.example.org", "192.0.2.20", "vm-a"),
        record("a.test.invalid", "198.51.100.20", "vm-a"),
    ] {
        let before = std::fs::read(&path).unwrap();
        assert!(
            !helper(
                &path,
                serde_json::json!({"operation":"upsert","expected":null,"desired":desired})
            )
            .status
            .success()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    let current = record("a.test.invalid", "192.0.2.20", "vm-a");
    assert!(
        helper(
            &path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":current})
        )
        .status
        .success()
    );
    let before = std::fs::read(&path).unwrap();
    for expected in [
        record("a.test.invalid", "192.0.2.21", "vm-a"),
        record("a.test.invalid", "192.0.2.20", "vm-b"),
    ] {
        assert_eq!(
            helper(
                &path,
                serde_json::json!({"operation":"delete","expected":expected})
            )
            .status
            .code(),
            Some(3)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
    assert!(
        helper(
            &path,
            serde_json::json!({"operation":"delete","expected":current})
        )
        .status
        .success()
    );
    assert!(
        helper(
            &path,
            serde_json::json!({"operation":"delete","expected":current})
        )
        .status
        .success()
    );
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        "192.0.2.80 foreign.test.invalid\n"
    );
}

#[test]
fn dns_manager_rejects_unusable_network_scope_and_host_addresses() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("hosts");
    let original = b"# retained\n";
    std::fs::write(&path, original).unwrap();
    for cidr in ["0.0.0.0/0", "192.0.2.1/24"] {
        let result = helper_with_scope(
            &path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("a.test.invalid","192.0.2.20","vm-a")}),
            "test.invalid",
            cidr,
        );
        assert!(!result.status.success(), "accepted management CIDR {cidr}");
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
    for address in ["192.0.2.0", "192.0.2.255"] {
        let result = helper(
            &path,
            serde_json::json!({"operation":"upsert","expected":null,"desired":record("a.test.invalid",address,"vm-a")}),
        );
        assert!(
            !result.status.success(),
            "accepted unusable host address {address}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}
