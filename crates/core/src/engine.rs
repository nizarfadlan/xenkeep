//! Sequencing boundary. Concrete engines use generic backend parameters, not trait objects.
#![allow(async_fn_in_trait)]

use crate::{Operation, Plan, Report, Result};

/// Consumer API independent of concrete adapter implementations.
///
/// ```
/// use xenkeep_core::{Engine, Operation, Plan, Report, Result};
/// async fn execute<E: Engine>(engine: &E, operation: Operation) -> Result<Report> {
///     let plan: Plan = engine.plan(operation).await?;
///     engine.apply(plan).await
/// }
/// ```
pub trait Engine {
    /// Validate configuration and perform authenticated read-only preflight.
    /// No secret generation, guest invocation, start, tag, revocation or other write is allowed.
    /// Disabled explicit workloads fail; disabled workloads in Up are skipped.
    async fn plan(&self, operation: Operation) -> Result<Plan>;

    /// Revalidate live destructive preconditions immediately before each mutation:
    /// protected-host restrictions, exact ownership, current DNS identity and disk exclusivity.
    /// Finish credential revocation before deleting VM evidence; sealed backends stop teardown.
    /// A plan is intent, never authority to trust stale inventory or replay ambiguous writes.
    async fn apply(&self, plan: Plan) -> Result<Report>;
}

use crate::{
    Config, Error,
    backend::{DnsBackend, VmBackend},
    config::Profile,
    model::*,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, net::IpAddr, time::Duration};
use tokio::time::{Instant, sleep, timeout_at};

const REQUIRED: &[VmCapability] = &[
    VmCapability::CustomCloudInit,
    VmCapability::ResourceSizing,
    VmCapability::TransactionalOwnership,
    VmCapability::RequestReconciliation,
    VmCapability::TaskResults,
    VmCapability::Tags,
    VmCapability::GuestAddresses,
    VmCapability::OwnedDiskCleanup,
];

/// Stable identity derived from the authenticated XO pool and DNS zone.
pub fn deployment_identity(config: &Config, inventory: &ResolvedInventory) -> Result<DeploymentId> {
    let mut origin = url::Url::parse(&config.xo.url)
        .map_err(|_| Error::InvalidConfig("invalid XO origin".into()))?;
    if origin.scheme() == "wss" {
        let _ = origin.set_scheme("https");
    }
    origin.set_path("");
    origin.set_query(None);
    origin.set_fragment(None);
    let identity = serde_json::to_vec(&(origin.as_str(), &inventory.pool_id, &config.dns.zone))
        .map_err(|_| Error::InvalidConfig("cannot encode deployment identity".into()))?;
    Ok(DeploymentId(format!("{:x}", Sha256::digest(identity))))
}

/// Phase-one VM and DNS sequencing. Planning never invokes the guest transport.
pub struct VmDnsEngine<V, D> {
    config: Config,
    vm: V,
    dns: D,
    deadline: Duration,
    poll_interval: Duration,
    public_key: Option<String>,
}

impl<V: VmBackend, D: DnsBackend> VmDnsEngine<V, D> {
    pub fn new(config: Config, vm: V, dns: D) -> Result<Self> {
        config.validate()?;
        let cidr: ipnet::IpNet = config
            .dns
            .cidr
            .parse()
            .map_err(|_| Error::InvalidConfig("invalid DNS CIDR".into()))?;
        if !matches!(cidr, ipnet::IpNet::V4(_)) {
            return Err(Error::UnsupportedCapability(
                "phase-one DNS readiness requires an IPv4 management CIDR".into(),
            ));
        }
        Ok(Self {
            config,
            vm,
            dns,
            deadline: Duration::from_secs(900),
            poll_interval: Duration::from_secs(1),
            public_key: None,
        })
    }

    /// Public SSH material only; private keys never enter plans or VM metadata.
    pub fn with_bootstrap_public_key(mut self, key: String) -> Result<Self> {
        crate::ssh::validate_public_key(&key)?;
        self.public_key = Some(key);
        Ok(self)
    }

    pub fn with_timing(mut self, deadline: Duration, poll_interval: Duration) -> Self {
        self.deadline = deadline;
        self.poll_interval = poll_interval;
        self
    }

    fn deployment(&self, inventory: &ResolvedInventory) -> Result<DeploymentId> {
        deployment_identity(&self.config, inventory)
    }

    fn protected(&self, name: &str) -> bool {
        [
            &self.config.infra.host,
            &self.config.keycloak.host,
            &self.config.observability.host,
        ]
        .into_iter()
        .any(|host| host == name)
            || self
                .config
                .secrets
                .raft
                .members
                .iter()
                .any(|member| member.host == name)
    }

    fn stable_address(&self, name: &str) -> Option<IpAddr> {
        if name == self.config.infra.host {
            self.config.infra.address
        } else if name == self.config.keycloak.host {
            self.config.keycloak.address
        } else if name == self.config.observability.host {
            self.config.observability.address
        } else {
            self.config
                .secrets
                .raft
                .members
                .iter()
                .find(|member| member.host == name)
                .map(|member| member.address)
        }
    }

    fn network_config(&self, name: &str) -> Result<Option<String>> {
        let Some(address) = self.stable_address(name) else {
            return Ok(None);
        };
        let cidr: ipnet::IpNet = self
            .config
            .dns
            .cidr
            .parse()
            .map_err(|_| Error::InvalidConfig("invalid DNS CIDR".into()))?;
        let gateway = self.config.dns.gateway.ok_or_else(|| {
            Error::InvalidConfig("DNS gateway required for static address".into())
        })?;
        let resolver = self.config.dns.resolver.ok_or_else(|| {
            Error::InvalidConfig("DNS resolver required for static address".into())
        })?;
        Ok(Some(format!(
            "version: 2\nethernets:\n  primary:\n    match:\n      name: \"e*\"\n    dhcp4: false\n    addresses: [\"{address}/{}\"]\n    routes:\n      - to: default\n        via: {gateway}\n    nameservers:\n      addresses: [{resolver}]\n      search: [{}]\n",
            cidr.prefix_len(),
            self.config.dns.zone
        )))
    }

    fn resources(&self, name: &str) -> Result<VmResources> {
        let profile_name = if name == self.config.infra.host
            || self
                .config
                .secrets
                .raft
                .members
                .iter()
                .any(|member| member.host == name)
        {
            &self.config.infra.profile
        } else if name == self.config.keycloak.host {
            &self.config.keycloak.profile
        } else if name == self.config.observability.host {
            &self.config.observability.profile
        } else {
            &self.workload(name)?.profile
        };
        let profile: &Profile = self
            .config
            .profiles
            .get(profile_name)
            .ok_or_else(|| Error::InvalidConfig("unknown profile".into()))?;
        Ok(VmResources {
            vcpus: profile.vcpu,
            memory_bytes: profile.memory_bytes()?,
            disk_bytes: profile.disk_bytes()?,
        })
    }

    fn workload(&self, name: &str) -> Result<&crate::config::VmConfig> {
        let vm = self
            .config
            .vms
            .iter()
            .find(|vm| vm.name == name)
            .ok_or_else(|| Error::InvalidConfig(format!("unknown workload {name}")))?;
        if !vm.enabled.is_enabled() {
            return Err(Error::Forbidden(format!("workload {name} is disabled")));
        }
        Ok(vm)
    }

    fn fqdn(&self, name: &str) -> String {
        format!("{name}.{}", self.config.dns.zone)
    }
    fn aliases(&self, name: &str) -> Vec<String> {
        let public_host = if name == self.config.keycloak.host {
            &self.config.keycloak.public_host
        } else if name == self.config.observability.host {
            &self.config.observability.public_host
        } else {
            return Vec::new();
        };
        if public_host.is_empty() {
            Vec::new()
        } else {
            vec![self.fqdn(public_host)]
        }
    }

    async fn existing(
        &self,
        inventory: &ResolvedInventory,
        name: &str,
        check_resources: bool,
    ) -> Result<Option<ManagedVm>> {
        let entries = self.vm.find_by_name(&inventory.pool_id, name).await?;
        if entries.is_empty() {
            return Ok(None);
        }
        if entries.len() != 1 {
            return Err(Error::Conflict(format!("ambiguous VM name {name}")));
        }
        let entry = &entries[0];
        let vm = entry
            .managed
            .as_ref()
            .ok_or_else(|| Error::Forbidden(format!("foreign VM {}", entry.id.0)))?;
        if vm.id != entry.id
            || entry.name != name
            || vm.name != name
            || vm.ownership.deployment != self.deployment(inventory)?
        {
            return Err(Error::Forbidden(format!(
                "ownership mismatch for {}",
                entry.id.0
            )));
        }
        if check_resources && vm.resources != self.resources(name)? {
            return Err(Error::Conflict(format!("resource drift for {}", vm.id.0)));
        }
        Ok(Some(vm.clone()))
    }

    async fn ready_address(
        &self,
        inventory: &ResolvedInventory,
        vm: &ManagedVm,
        end: Instant,
    ) -> Result<IpAddr> {
        let cidr: ipnet::IpNet = self
            .config
            .dns
            .cidr
            .parse()
            .map_err(|_| Error::InvalidConfig("invalid DNS CIDR".into()))?;
        loop {
            let addresses = timeout_at(end, self.vm.guest_addresses(&vm.id))
                .await
                .map_err(|_| Error::Timeout(format!("guest addresses for {}", vm.id.0)))??;
            let candidates: Vec<_> = addresses
                .into_iter()
                .filter(|guest| guest.address.is_ipv4() && cidr.contains(&guest.address))
                .collect();
            let stable = self.stable_address(&vm.name);
            if let Some(stable) = stable {
                if let Some(guest) = candidates.iter().find(|guest| {
                    guest.address == stable
                        && guest.network_id.as_deref() == Some(inventory.network_id.as_str())
                }) {
                    return Ok(guest.address);
                }
                if Instant::now() >= end {
                    return Err(Error::Timeout(format!(
                        "stable management address unconfirmed; VM {} retained for repair",
                        vm.id.0
                    )));
                }
                sleep(
                    self.poll_interval
                        .min(end.saturating_duration_since(Instant::now())),
                )
                .await;
                continue;
            }
            let unique: BTreeSet<_> = candidates.iter().map(|guest| guest.address).collect();
            let selected = if unique.len() == 1 {
                unique.first().copied()
            } else {
                let management: BTreeSet<_> = candidates
                    .iter()
                    .filter(|guest| {
                        guest.network_id.as_deref() == Some(inventory.network_id.as_str())
                    })
                    .map(|guest| guest.address)
                    .collect();
                if management.len() == 1 {
                    management.first().copied()
                } else if unique.len() > 1 {
                    return Err(Error::Conflict(format!(
                        "multiple management addresses for {}",
                        vm.id.0
                    )));
                } else {
                    None
                }
            };
            if let Some(address) = selected {
                return Ok(address);
            }
            if Instant::now() >= end {
                return Err(Error::Timeout(format!(
                    "guest management address for {}",
                    vm.id.0
                )));
            }
            sleep(
                self.poll_interval
                    .min(end.saturating_duration_since(Instant::now())),
            )
            .await;
        }
    }

    async fn reconcile(&self, inventory: &ResolvedInventory, name: &str) -> Result<ResourceReport> {
        let end = Instant::now() + self.deadline;
        let mut vm = if let Some(vm) = self.existing(inventory, name, true).await? {
            vm
        } else {
            let key = match &self.public_key {
                Some(key) => key.clone(),
                None => crate::ssh::bootstrap_public_key(&self.config.management).await?,
            };
            let marker = format!("{}-{}", std::process::id(), crate::ssh::request_nonce()?);
            let ownership = Ownership {
                deployment: self.deployment(inventory)?,
                request_marker: marker,
            };
            let resources = self.resources(name)?;
            let network_config = self.network_config(name)?;
            let mut cloud_init = self.cloud_init(name, &key)?;
            let alias = crate::access::fqdn(&self.config, name);
            let host_key = crate::ssh::generate_host_key(&alias).await?;
            crate::ssh::pin_host_key(
                &self.config.management.known_hosts,
                &alias,
                &host_key.public,
            )?;
            cloud_init = crate::ssh::with_host_key(&cloud_init, &host_key)?;
            let request = CreateVmRequest {
                name: name.into(),
                inventory: inventory.clone(),
                resources,
                ownership: ownership.clone(),
                cloud_init,
                network_config,
            };
            let outcome = timeout_at(end, self.vm.create_stopped(&request))
                .await
                .unwrap_or_else(|_| {
                    Err(Error::AmbiguousOutcome(format!(
                        "create deadline marker {}",
                        ownership.request_marker
                    )))
                });
            match outcome {
                Ok(vm) => vm,
                Err(error @ (Error::Timeout(_) | Error::AmbiguousOutcome(_))) => {
                    let found = self.vm.find_by_request(&ownership).await?;
                    match found.as_slice() {
                        [vm] if vm.name == name
                            && vm.ownership == ownership
                            && vm.resources == request.resources =>
                        {
                            vm.clone()
                        }
                        [] => return Err(error),
                        _ => {
                            return Err(Error::AmbiguousOutcome(format!(
                                "creation marker {}",
                                ownership.request_marker
                            )));
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        };
        // Never trust create results in place of fresh authoritative name/ownership reads.
        let current = self.existing(inventory, name, true).await?.ok_or_else(|| {
            Error::AmbiguousOutcome(format!("created VM {} is not visible", vm.id.0))
        })?;
        if current.id != vm.id {
            return Err(Error::Conflict(format!("VM identity changed for {name}")));
        }
        vm = current;
        match vm.power_state {
            VmPowerState::Stopped => {
                timeout_at(end, self.vm.start(&vm)).await.map_err(|_| {
                    Error::AmbiguousOutcome(format!("start deadline for VM {}", vm.id.0))
                })??
            }
            VmPowerState::Running => {}
            VmPowerState::Unknown => {
                return Err(Error::Conflict(format!(
                    "unknown power state for {}",
                    vm.id.0
                )));
            }
        }
        let address = self.ready_address(inventory, &vm, end).await?;
        let primary = ManagedDnsRecord {
            fqdn: self.fqdn(name),
            address,
            vm_id: vm.id.clone(),
            deployment: vm.ownership.deployment.clone(),
        };
        let mut records = vec![primary];
        records.extend(self.aliases(name).into_iter().map(|fqdn| ManagedDnsRecord {
            fqdn,
            address,
            vm_id: vm.id.clone(),
            deployment: vm.ownership.deployment.clone(),
        }));
        let dns_result = timeout_at(end, async {
            for record in &records {
                let old = self.dns.read_exact(&record.fqdn).await?;
                if let Some(old) = &old
                    && (old.deployment != record.deployment || old.vm_id != record.vm_id)
                {
                    return Err(Error::Conflict(format!(
                        "DNS ownership mismatch for {}",
                        record.fqdn
                    )));
                }
                self.dns.upsert(old.as_ref(), record).await?;
                loop {
                    if self.dns.resolves_to(&record.fqdn, address).await? {
                        break;
                    }
                    if Instant::now() >= end {
                        return Err(Error::Timeout(format!("DNS readiness for {}", vm.id.0)));
                    }
                    sleep(
                        self.poll_interval
                            .min(end.saturating_duration_since(Instant::now())),
                    )
                    .await;
                }
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err(Error::Timeout(format!("DNS deadline for VM {}", vm.id.0))));
        match dns_result {
            Ok(()) => Ok(ResourceReport {
                name: name.into(),
                vm_id: Some(vm.id),
                status: ResourceStatus::Ready,
            }),
            Err(Error::Conflict(message)) => Err(Error::Conflict(format!(
                "{message}; VM {} retained for repair",
                vm.id.0
            ))),
            Err(Error::Forbidden(message)) => Err(Error::Forbidden(format!(
                "{message}; VM {} retained for repair",
                vm.id.0
            ))),
            Err(Error::AmbiguousOutcome(message)) => Err(Error::AmbiguousOutcome(format!(
                "{message}; VM {} retained for repair",
                vm.id.0
            ))),
            Err(Error::Timeout(message)) => Err(Error::Timeout(format!(
                "{message}; VM {} retained for repair",
                vm.id.0
            ))),
            Err(Error::Transport(_)) => Ok(ResourceReport {
                name: name.into(),
                vm_id: Some(vm.id),
                status: ResourceStatus::Degraded,
            }),
            Err(error) => Err(error),
        }
    }

    fn cloud_init(&self, name: &str, key: &str) -> Result<SecretValue> {
        let mut value = serde_json::json!({ "hostname": name, "ssh_deletekeys": true,
            "ssh_genkeytypes": ["ed25519", "rsa"], "disable_root": true,
            "users": [{"name": self.config.management.user, "sudo": false, "shell": "/bin/bash", "ssh_authorized_keys": [key]}] });
        if self
            .config
            .secrets
            .raft
            .members
            .iter()
            .any(|member| member.host == name)
            && name != self.config.infra.host
        {
            value["users"][0]["sudo"] = serde_json::json!(
                "ALL=(root) NOPASSWD: /usr/local/sbin/xenkeep-openbao-install \"\""
            );
            value["packages"] =
                serde_json::json!(["python3", "util-linux", "ca-certificates", "nftables"]);
            value["write_files"] = serde_json::json!([{"path":"/usr/local/sbin/xenkeep-openbao-install","permissions":"0755","content":include_str!("../../../assets/openbao-install.sh")}]);
            value["runcmd"] = serde_json::json!([]);
        }
        if name == self.config.infra.host {
            value["users"][0]["sudo"] = if self.config.secrets.host.is_empty() {
                serde_json::json!("ALL=(root) NOPASSWD: /usr/local/sbin/xenkeep-dns-manager \"\"")
            } else {
                serde_json::json!(
                    "ALL=(root) NOPASSWD: /usr/local/sbin/xenkeep-dns-manager \"\", /usr/local/sbin/xenkeep-openbao-install \"\""
                )
            };
            let pins: serde_yaml::Value =
                serde_yaml::from_str(include_str!("../../../versions.lock.yaml"))
                    .map_err(|_| Error::InvalidConfig("invalid component pins".into()))?;
            let artifact = pins["components"]["coredns"]["artifact"]
                .as_str()
                .ok_or_else(|| Error::UnsupportedCapability("pinned CoreDNS artifact".into()))?;
            let hash = pins["components"]["coredns"]["sha256"]
                .as_str()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| Error::UnsupportedCapability("pinned CoreDNS sha256".into()))?;
            let address = self
                .config
                .infra
                .address
                .ok_or_else(|| Error::InvalidConfig("infra address required".into()))?;
            if !address.is_ipv4() {
                return Err(Error::UnsupportedCapability(
                    "phase-one DNS requires IPv4".into(),
                ));
            }
            let corefile = format!(
                "{}:53 {{\n    hosts {} {{\n        ttl 5\n        reload 1s\n    }}\n    errors\n}}\n",
                self.config.dns.zone,
                self.config.dns.hosts_file.display()
            );
            let bootstrap = r#"import json, subprocess, hashlib, tarfile, urllib.request, os
from pathlib import Path
c=json.loads(Path('/etc/xenkeep/bootstrap.json').read_text())
if os.uname().machine != 'x86_64': raise SystemExit('pinned CoreDNS platform requires x86_64')
data=urllib.request.urlopen(c['artifact'],timeout=30).read()
if hashlib.sha256(data).hexdigest()!=c['sha256']: raise SystemExit('CoreDNS digest mismatch')
import io
with tarfile.open(fileobj=io.BytesIO(data)) as t:
    b=t.extractfile('coredns')
    if b is None: raise SystemExit('CoreDNS binary absent')
    Path('/usr/local/bin/coredns').write_bytes(b.read())
os.chmod('/usr/local/bin/coredns',0o755)
p=Path(c['hosts_file']); p.parent.mkdir(parents=True,exist_ok=True)
if not p.exists():
    p.touch(); p.chmod(0o644)
subprocess.run(['systemctl','daemon-reload'],check=True)
subprocess.run(['systemctl','enable','--now','coredns.service'],check=True)
"#;
            value["packages"] =
                serde_json::json!(["python3", "util-linux", "ca-certificates", "nftables"]);
            let mut write_files = vec![
                serde_json::json!({"path":"/usr/local/sbin/xenkeep-dns-manager","permissions":"0755","content":include_str!("../../../assets/dns-manager.sh")}),
            ];
            if !self.config.secrets.host.is_empty() {
                write_files.push(serde_json::json!({"path":"/usr/local/sbin/xenkeep-openbao-install","permissions":"0755","content":include_str!("../../../assets/openbao-install.sh")}));
            }
            write_files.extend([
                serde_json::json!({"path":"/etc/xenkeep/Corefile","permissions":"0644","content":corefile}),
                serde_json::json!({"path":"/etc/xenkeep/bootstrap.json","permissions":"0644","content":serde_json::json!({"artifact":artifact,"sha256":hash,"hosts_file":self.config.dns.hosts_file,"zone":self.config.dns.zone,"cidr":self.config.dns.cidr}).to_string()}),
                serde_json::json!({"path":"/etc/xenkeep/bootstrap.py","permissions":"0644","content":bootstrap}),
                serde_json::json!({"path":"/etc/systemd/system/coredns.service","permissions":"0644","content":"[Unit]\nAfter=network-online.target\nWants=network-online.target\n[Service]\nExecStart=/usr/local/bin/coredns -conf /etc/xenkeep/Corefile\nDynamicUser=yes\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nRestart=on-failure\n[Install]\nWantedBy=multi-user.target\n"}),
            ]);
            value["write_files"] = serde_json::json!(write_files);
            value["runcmd"] = serde_json::json!([["python3", "/etc/xenkeep/bootstrap.py"]]);
        }
        let yaml = serde_yaml::to_string(&value)
            .map_err(|_| Error::InvalidConfig("cannot encode cloud-init".into()))?;
        Ok(SecretValue::new(
            format!("#cloud-config\n{yaml}").into_bytes(),
        ))
    }
}

impl<V: VmBackend, D: DnsBackend> Engine for VmDnsEngine<V, D> {
    async fn plan(&self, operation: Operation) -> Result<Plan> {
        self.config.validate()?;
        if matches!(
            operation,
            Operation::Provision(Stage::Idp | Stage::Oidc) | Operation::EnrollVm(_)
        ) {
            return Err(Error::UnsupportedCapability(
                "phase-one supports DNS-only infra provisioning".into(),
            ));
        }
        if let Operation::DestroyVm {
            name,
            purge_secrets,
        } = &operation
        {
            if self.protected(name) {
                return Err(Error::Forbidden(format!(
                    "protected infrastructure VM {name}"
                )));
            }
            if *purge_secrets {
                return Err(Error::UnsupportedCapability(
                    "secret purge requires phase two".into(),
                ));
            }
            if !self.config.vms.iter().any(|vm| &vm.name == name) {
                return Err(Error::InvalidConfig(format!("unknown workload {name}")));
            }
        }
        if let Operation::CreateVm(name) = &operation {
            self.workload(name)?;
        }
        let inventory = self
            .vm
            .resolve_inventory(&InventorySelection {
                pool: self.config.xo.pool.clone(),
                template: self.config.xo.template.clone(),
                network: self.config.xo.network.clone(),
                sr: self.config.xo.sr.clone(),
            })
            .await?;
        let evidence = self
            .vm
            .check_capabilities(
                &inventory,
                if matches!(operation, Operation::Status) {
                    &[]
                } else {
                    REQUIRED
                },
            )
            .await?;
        let mut actions = Vec::new();
        let mut names = Vec::new();
        match &operation {
            Operation::CreateVm(name) => names.push(name.clone()),
            Operation::Provision(Stage::Infra) => {
                if self.config.stages.infra.is_enabled() {
                    names.push(self.config.infra.host.clone());
                    names.extend(
                        self.config
                            .secrets
                            .raft
                            .members
                            .iter()
                            .filter(|member| member.host != self.config.infra.host)
                            .map(|member| member.host.clone()),
                    );
                } else {
                    actions.push(PlannedAction::VerifyDependencies(Stage::Infra));
                }
            }
            Operation::Up => {
                if self.config.stages.idp.is_enabled() || self.config.stages.oidc.is_enabled() {
                    return Err(Error::UnsupportedCapability("up requires later identity phases; disable idp/oidc for phase-one DNS/workloads".into()));
                }
                if self.config.stages.infra.is_enabled() {
                    names.push(self.config.infra.host.clone());
                    names.extend(
                        self.config
                            .secrets
                            .raft
                            .members
                            .iter()
                            .filter(|member| member.host != self.config.infra.host)
                            .map(|member| member.host.clone()),
                    );
                } else {
                    actions.push(PlannedAction::VerifyDependencies(Stage::Infra));
                }
                names.extend(
                    self.config
                        .vms
                        .iter()
                        .filter(|vm| vm.enabled.is_enabled())
                        .map(|vm| vm.name.clone()),
                );
            }
            Operation::DestroyVm {
                name,
                purge_secrets,
            } => {
                if let Some(vm) = self.existing(&inventory, name, false).await? {
                    actions.push(PlannedAction::DestroyVm {
                        vm,
                        purge_secrets: *purge_secrets,
                    });
                }
            }
            Operation::Status => actions.push(PlannedAction::ReadStatus),
            Operation::Provision(Stage::Idp | Stage::Oidc) | Operation::EnrollVm(_) => {
                unreachable!()
            }
        }
        for name in names {
            let vm = self.existing(&inventory, &name, true).await?;
            actions.push(PlannedAction::ReconcileVm {
                name,
                existing_id: vm.map(|v| v.id),
            });
        }
        Ok(Plan {
            operation,
            actions,
            inventory: Some(inventory),
            capability_evidence: Some(evidence),
        })
    }

    async fn apply(&self, plan: Plan) -> Result<Report> {
        let fresh = self.plan(plan.operation.clone()).await?;
        // Replanning, rather than trusting public action values, also permits absent-resource retries.
        if fresh.inventory != plan.inventory
            || fresh.capability_evidence != plan.capability_evidence
        {
            return Err(Error::Conflict(
                "selected inventory or API contract changed since planning".into(),
            ));
        }
        if matches!(plan.operation, Operation::DestroyVm { .. }) {
            let planned = plan.actions.iter().find_map(|action| match action {
                PlannedAction::DestroyVm { vm, .. } => Some(vm),
                _ => None,
            });
            let current = fresh.actions.iter().find_map(|action| match action {
                PlannedAction::DestroyVm { vm, .. } => Some(vm),
                _ => None,
            });
            if current.is_some() && current != planned {
                return Err(Error::Conflict(
                    "destroy target changed since planning; repeat explicit preflight".into(),
                ));
            }
        }
        let inventory = fresh
            .inventory
            .as_ref()
            .ok_or_else(|| Error::InvalidConfig("missing planned inventory".into()))?;
        let mut resources = Vec::new();
        for action in &fresh.actions {
            match action {
                PlannedAction::ReconcileVm { name, .. } => {
                    let report = self.reconcile(inventory, name).await?;
                    let degraded = report.status == ResourceStatus::Degraded;
                    resources.push(report);
                    if degraded {
                        break;
                    }
                }
                PlannedAction::DestroyVm { vm, .. } => {
                    if self.protected(&vm.name) {
                        return Err(Error::Forbidden("protected infrastructure VM".into()));
                    }
                    let current = self.existing(inventory, &vm.name, false).await?;
                    if let Some(current) = current {
                        if &current != vm {
                            return Err(Error::Conflict(format!(
                                "VM changed before destroy {}",
                                vm.id.0
                            )));
                        }
                        if let Some(record) = self.dns.read_exact(&self.fqdn(&vm.name)).await? {
                            if record.vm_id != vm.id || record.deployment != vm.ownership.deployment
                            {
                                return Err(Error::Conflict(format!(
                                    "DNS identity changed for {}",
                                    vm.id.0
                                )));
                            }
                            self.dns.delete_exact(&record).await?;
                        }
                        let rechecked = self.existing(inventory, &vm.name, false).await?;
                        if rechecked.as_ref() != Some(vm) {
                            return Err(Error::Conflict(format!(
                                "VM changed during teardown {}",
                                vm.id.0
                            )));
                        }
                        self.vm.destroy_owned(vm).await?;
                    }
                    resources.push(ResourceReport {
                        name: vm.name.clone(),
                        vm_id: Some(vm.id.clone()),
                        status: ResourceStatus::Ready,
                    });
                }
                PlannedAction::VerifyDependencies(Stage::Infra) => {
                    let address = self.config.infra.address.ok_or_else(|| {
                        Error::InvalidConfig("external infra stable address required".into())
                    })?;
                    if !self
                        .dns
                        .resolves_to(&self.fqdn(&self.config.infra.host), address)
                        .await?
                    {
                        return Err(Error::Conflict(
                            "external DNS dependency is not ready".into(),
                        ));
                    }
                }
                PlannedAction::ReadStatus => {
                    for vm in self.vm.list_owned(&self.deployment(inventory)?).await? {
                        if self.config.vms.iter().any(|configured| {
                            configured.name == vm.name && !configured.enabled.is_enabled()
                        }) {
                            continue;
                        }
                        let ready = if vm.power_state == VmPowerState::Running {
                            let mut ready = true;
                            for fqdn in
                                std::iter::once(self.fqdn(&vm.name)).chain(self.aliases(&vm.name))
                            {
                                let Some(record) = self.dns.read_exact(&fqdn).await? else {
                                    ready = false;
                                    break;
                                };
                                if record.vm_id != vm.id
                                    || record.deployment != vm.ownership.deployment
                                    || !self.dns.resolves_to(&fqdn, record.address).await?
                                {
                                    ready = false;
                                    break;
                                }
                            }
                            ready
                        } else {
                            false
                        };
                        resources.push(ResourceReport {
                            name: vm.name,
                            vm_id: Some(vm.id),
                            status: if ready {
                                ResourceStatus::Ready
                            } else {
                                ResourceStatus::Degraded
                            },
                        });
                    }
                    let mut required: Vec<&str> = self
                        .config
                        .vms
                        .iter()
                        .filter(|vm| vm.enabled.is_enabled())
                        .map(|vm| vm.name.as_str())
                        .collect();
                    if self.config.stages.infra.is_enabled() {
                        required.push(&self.config.infra.host);
                    }
                    for name in required {
                        if !resources.iter().any(|resource| resource.name == name) {
                            resources.push(ResourceReport {
                                name: name.into(),
                                vm_id: None,
                                status: ResourceStatus::Degraded,
                            });
                        }
                    }
                }
                _ => {
                    return Err(Error::UnsupportedCapability(
                        "stage not implemented in phase one".into(),
                    ));
                }
            }
        }
        if matches!(fresh.operation, Operation::Up | Operation::Status) {
            resources.extend(
                self.config
                    .vms
                    .iter()
                    .filter(|vm| !vm.enabled.is_enabled())
                    .map(|vm| ResourceReport {
                        name: vm.name.clone(),
                        vm_id: None,
                        status: ResourceStatus::Skipped,
                    }),
            );
        }
        Ok(Report {
            operation: fresh.operation,
            resources,
            capability_evidence: fresh.capability_evidence,
        })
    }
}

/// Guest deployment is deliberately separate from API initialization and custody.
pub trait SecretInfrastructure {
    async fn reconcile(&self, config: &Config) -> Result<()>;
    async fn guest_public_config(
        &self,
        config: &Config,
    ) -> Result<crate::enrollment::GuestPublicConfig>;
    async fn guest_public_config_for(
        &self,
        config: &Config,
        _name: &str,
    ) -> Result<crate::enrollment::GuestPublicConfig> {
        self.guest_public_config(config).await
    }
    async fn reconcile_identity(&self, _config: &Config) -> Result<()> {
        Err(Error::UnsupportedCapability(
            "identity guest installer".into(),
        ))
    }
}

/// Adds secret identity to the existing ownership-checked VM/DNS engine.
pub struct SecretsEngine<V, D, S, I> {
    lifecycle: VmDnsEngine<V, D>,
    secrets: S,
    infrastructure: I,
}

impl<V: VmBackend, D: DnsBackend, S: crate::backend::SecretBackend, I: SecretInfrastructure>
    SecretsEngine<V, D, S, I>
{
    pub fn new(lifecycle: VmDnsEngine<V, D>, secrets: S, infrastructure: I) -> Self {
        Self {
            lifecycle,
            secrets,
            infrastructure,
        }
    }

    async fn require_ready(&self) -> Result<()> {
        let status = self.secrets.seal_status().await?;
        if !status.initialized {
            return Err(Error::Conflict("secrets backend is not initialized; run provision infra and complete encrypted recovery custody".into()));
        }
        if status.sealed {
            return Err(Error::Sealed(
                "manual unseal quorum is required; submit shares through secrets unseal".into(),
            ));
        }
        Ok(())
    }
}

/// Freeze issuance, reconcile authoritative handles, then revoke every distinct credential kind.
/// The tombstone remains until the caller has verified DNS/VM deletion.
pub async fn revoke_machine<S: crate::backend::SecretBackend>(
    secrets: &S,
    vm: &VmId,
) -> Result<()> {
    let status = secrets.seal_status().await?;
    if !status.initialized || status.sealed {
        return Err(Error::Sealed(
            "machine teardown requires an initialized, unsealed backend".into(),
        ));
    }
    secrets.begin_teardown(vm).await?;
    let handles = secrets.machine_handles(vm).await?;
    if &handles.vm_id != vm {
        return Err(Error::Conflict(
            "machine revocation ledger identity mismatch".into(),
        ));
    }
    for accessor in &handles.pending_wrappers {
        secrets.revoke_wrapping_token(accessor).await?;
    }
    for accessor in &handles.secret_ids {
        secrets.revoke_secret_id(vm, accessor).await?;
    }
    for accessor in &handles.tokens {
        secrets.revoke_token(accessor).await?;
    }
    for serial in &handles.certificates {
        secrets.revoke_certificate(serial).await?;
    }
    Ok(())
}

impl<V: VmBackend, D: DnsBackend, S: crate::backend::SecretBackend, I: SecretInfrastructure>
    SecretsEngine<V, D, S, I>
{
    async fn reconcile_machine(
        &self,
        inventory: &ResolvedInventory,
        name: &str,
    ) -> Result<ResourceReport> {
        self.require_ready().await?;
        let lifecycle = &self.lifecycle;
        let existing = lifecycle.existing(inventory, name, true).await?;
        let deployment = lifecycle.deployment(inventory)?;
        let marker = existing
            .as_ref()
            .map(|vm| vm.ownership.request_marker.clone())
            .unwrap_or_else(|| enrollment_marker(&deployment, name));
        let service;
        let workload = if name == lifecycle.config.keycloak.host
            || name == lifecycle.config.observability.host
        {
            let idp = name == lifecycle.config.keycloak.host;
            service = crate::config::VmConfig {
                name: name.into(),
                profile: if idp {
                    lifecycle.config.keycloak.profile.clone()
                } else {
                    lifecycle.config.observability.profile.clone()
                },
                secrets: if idp {
                    let mut secrets = vec![
                        "keycloak/db".into(),
                        "keycloak/clients/xenkeep-provisioner".into(),
                        lifecycle.config.xo.token_path.clone(),
                        "state/access".into(),
                        "grafana/admin".into(),
                    ];
                    if crate::access::credential(
                        &self.secrets,
                        &crate::access::path(&lifecycle.config, "keycloak/admin"),
                        "password",
                    )
                    .await?
                    .is_some()
                    {
                        secrets.push("keycloak/admin".into());
                    }
                    secrets
                } else {
                    vec!["grafana/admin".into(), "keycloak/clients/grafana".into()]
                },
                ssh_principals: vec!["ops".into(), "admin".into(), "root".into()],
                reload: None,
                enabled: crate::config::Enablement::Enabled,
            };
            &service
        } else {
            lifecycle.workload(name)?
        };
        let request = EnrollmentRequest {
            deployment: deployment.clone(),
            request_marker: marker.clone(),
            vm_name: name.into(),
            fqdn: lifecycle.fqdn(name),
            alt_names: lifecycle.aliases(name),
            management_cidr: lifecycle
                .config
                .dns
                .cidr
                .parse()
                .map_err(|_| Error::InvalidConfig("invalid management CIDR".into()))?,
            secret_paths: workload
                .secrets
                .iter()
                .map(|secret| {
                    if lifecycle.config.vms.iter().any(|vm| vm.name == name) {
                        SecretPath {
                            mount: lifecycle.config.secrets.kv_mount.clone(),
                            path: format!(
                                "{}/vms/{name}/{secret}",
                                lifecycle.config.secrets.kv_prefix
                            ),
                        }
                    } else {
                        crate::access::path(&lifecycle.config, secret)
                    }
                })
                .collect(),
            ssh_principals: workload.ssh_principals.clone(),
        };
        let bound = self.secrets.machine_vm_by_request_marker(&marker).await?;
        let enrollment = if let (Some(current), Some(bound)) = (existing.as_ref(), bound.as_ref()) {
            if current.id != bound.id || current.ownership != bound.ownership {
                return Err(Error::Conflict(
                    "machine binding conflicts with current owned VM".into(),
                ));
            }
            None
        } else {
            match self.secrets.find_machine_enrollment(&marker).await? {
                Some(pending) => Some(pending),
                None if existing.is_none() => Some(self.secrets.enroll_machine(&request).await?),
                None => None,
            }
        };
        let vm = if let Some(vm) = existing {
            vm
        } else {
            let enrollment = enrollment
                .as_ref()
                .ok_or_else(|| Error::Conflict("machine enrollment missing before clone".into()))?;
            let public = self
                .infrastructure
                .guest_public_config_for(&lifecycle.config, name)
                .await?;
            let ownership = Ownership {
                deployment,
                request_marker: marker,
            };
            let cloud_init = crate::enrollment::render_cloud_init(&request, enrollment, &public)?;
            let resources = lifecycle.resources(name)?;
            let network_config = lifecycle.network_config(name)?;
            if lifecycle.existing(inventory, name, true).await?.is_some()
                || !lifecycle.vm.find_by_request(&ownership).await?.is_empty()
            {
                return Err(Error::Conflict("VM appeared during enrollment; retain pending credentials and repeat reconciliation instead of cloning again".into()));
            }
            let alias = crate::access::fqdn(&lifecycle.config, name);
            let host_key = crate::ssh::generate_host_key(&alias).await?;
            crate::ssh::pin_host_key(
                &lifecycle.config.management.known_hosts,
                &alias,
                &host_key.public,
            )?;
            let cloud_init = crate::ssh::with_host_key(&cloud_init, &host_key)?;
            let create = CreateVmRequest {
                name: name.into(),
                inventory: inventory.clone(),
                resources,
                ownership: ownership.clone(),
                cloud_init,
                network_config,
            };
            self.secrets
                .begin_machine_creation(&ownership.request_marker)
                .await?;
            let result = timeout_at(
                Instant::now() + lifecycle.deadline,
                lifecycle.vm.create_stopped(&create),
            )
            .await
            .unwrap_or_else(|_| {
                Err(Error::AmbiguousOutcome(
                    "enrolled clone deadline; reconcile stable request marker before retry".into(),
                ))
            });
            match result {
                Ok(vm) => vm,
                Err(error @ (Error::Timeout(_) | Error::AmbiguousOutcome(_))) => {
                    match lifecycle.vm.find_by_request(&ownership).await?.as_slice() {
                        [vm] if vm.name == name
                            && vm.ownership == ownership
                            && vm.resources == create.resources =>
                        {
                            vm.clone()
                        }
                        [] => return Err(error),
                        _ => {
                            return Err(Error::AmbiguousOutcome(
                                "enrolled clone request matches multiple or incompatible VMs"
                                    .into(),
                            ));
                        }
                    }
                }
                Err(error) => return Err(error),
            }
        };
        let current = lifecycle
            .existing(inventory, name, true)
            .await?
            .ok_or_else(|| Error::AmbiguousOutcome("enrolled clone not yet visible".into()))?;
        if current.id != vm.id {
            return Err(Error::Conflict(
                "enrolled clone identity changed before binding".into(),
            ));
        }
        self.secrets.bind_machine(&current).await?;
        // Ledger absence is never interpreted as a healthy unenrolled phase-one workload.
        self.secrets.machine_handles(&current.id).await?;
        lifecycle.reconcile(inventory, name).await
    }
}

impl<V: VmBackend, D: DnsBackend, S: crate::backend::SecretBackend, I: SecretInfrastructure> Engine
    for SecretsEngine<V, D, S, I>
{
    async fn plan(&self, operation: Operation) -> Result<Plan> {
        if matches!(operation, Operation::Provision(Stage::Idp)) {
            self.require_ready().await?;
            let mut plan = self.lifecycle.plan(Operation::Status).await?;
            plan.operation = operation;
            plan.actions = if self.lifecycle.config.stages.idp.is_enabled() {
                let inventory = plan
                    .inventory
                    .as_ref()
                    .ok_or_else(|| Error::InvalidConfig("missing inventory".into()))?;
                plan.capability_evidence = Some(
                    self.lifecycle
                        .vm
                        .check_capabilities(inventory, REQUIRED)
                        .await?,
                );
                let mut actions = Vec::new();
                for name in [
                    &self.lifecycle.config.keycloak.host,
                    &self.lifecycle.config.observability.host,
                ] {
                    actions.push(PlannedAction::ReconcileVm {
                        name: name.clone(),
                        existing_id: self
                            .lifecycle
                            .existing(inventory, name, true)
                            .await?
                            .map(|vm| vm.id),
                    });
                }
                actions.push(PlannedAction::ReconcileStage(Stage::Idp));
                actions
            } else {
                vec![PlannedAction::VerifyDependencies(Stage::Idp)]
            };
            return Ok(plan);
        }
        let mut vm_operation = operation.clone();
        if let Operation::EnrollVm(name) = &operation {
            vm_operation = Operation::DestroyVm {
                name: name.clone(),
                purge_secrets: false,
            };
        }
        if let Operation::DestroyVm { purge_secrets, .. } = &mut vm_operation {
            *purge_secrets = false;
        }
        let mut plan = self.lifecycle.plan(vm_operation).await?;
        plan.operation = operation.clone();
        if let Operation::EnrollVm(name) = &operation {
            let inventory = plan
                .inventory
                .as_ref()
                .ok_or_else(|| Error::InvalidConfig("missing inventory".into()))?;
            let deployment = self.lifecycle.deployment(inventory)?;
            let ownership = Ownership {
                request_marker: enrollment_marker(&deployment, name),
                deployment,
            };
            match self
                .lifecycle
                .vm
                .find_by_request(&ownership)
                .await?
                .as_slice()
            {
                [] => {
                    plan.actions = vec![PlannedAction::RecoverPendingEnrollment {
                        name: name.clone(),
                        request_marker: ownership.request_marker,
                    }]
                }
                [vm] if vm.name == *name && vm.ownership == ownership => {
                    let current = self.lifecycle.existing(inventory, name, false).await?;
                    if current.as_ref() != Some(vm) {
                        return Err(Error::Conflict(
                            "request marker and owned VM inventory disagree".into(),
                        ));
                    }
                    plan.actions = vec![PlannedAction::RotateMachineCredential { vm: vm.clone() }];
                }
                _ => {
                    return Err(Error::AmbiguousOutcome(
                        "request marker identifies multiple or incompatible VMs".into(),
                    ));
                }
            }
        }
        if let Operation::DestroyVm {
            name,
            purge_secrets,
        } = &operation
        {
            if plan.actions.is_empty() {
                let inventory = plan
                    .inventory
                    .as_ref()
                    .ok_or_else(|| Error::InvalidConfig("missing inventory".into()))?;
                let deployment = self.lifecycle.deployment(inventory)?;
                let marker = enrollment_marker(&deployment, name);
                if let Some(vm) = self.secrets.machine_vm_by_request_marker(&marker).await? {
                    if vm.name != *name
                        || vm.ownership.deployment != deployment
                        || vm.ownership.request_marker != marker
                    {
                        return Err(Error::Forbidden(
                            "bound teardown identity does not match this deployment".into(),
                        ));
                    }
                    plan.actions.push(PlannedAction::DestroyVm {
                        vm,
                        purge_secrets: *purge_secrets,
                    });
                }
            }
            for action in &mut plan.actions {
                if let PlannedAction::DestroyVm {
                    purge_secrets: purge,
                    ..
                } = action
                {
                    *purge = *purge_secrets;
                }
            }
        }
        if !matches!(
            plan.operation,
            Operation::Provision(Stage::Infra) | Operation::Status | Operation::Up
        ) {
            self.require_ready().await?;
        } else if !matches!(
            plan.operation,
            Operation::Provision(Stage::Infra) | Operation::Up
        ) || self.lifecycle.config.secrets.host.is_empty()
            || !self.lifecycle.config.stages.infra.is_enabled()
        {
            self.secrets.seal_status().await?;
        }
        Ok(plan)
    }

    async fn apply(&self, plan: Plan) -> Result<Report> {
        let fresh = self.plan(plan.operation.clone()).await?;
        if fresh.inventory != plan.inventory
            || fresh.capability_evidence != plan.capability_evidence
        {
            return Err(Error::Conflict(
                "inventory or API contract changed since preflight".into(),
            ));
        }
        if let [
            PlannedAction::RecoverPendingEnrollment {
                name,
                request_marker,
            },
        ] = fresh.actions.as_slice()
        {
            if !matches!(fresh.operation, Operation::EnrollVm(_)) {
                return Err(Error::InvalidConfig(
                    "pending enrollment recovery requires explicit operation intent".into(),
                ));
            }
            let inventory = fresh
                .inventory
                .as_ref()
                .ok_or_else(|| Error::InvalidConfig("missing inventory".into()))?;
            let deployment = self.lifecycle.deployment(inventory)?;
            let marker = enrollment_marker(&deployment, name);
            if &marker != request_marker {
                return Err(Error::Conflict(
                    "pending enrollment recovery marker changed".into(),
                ));
            }
            if self
                .lifecycle
                .existing(inventory, name, false)
                .await?
                .is_some()
                || !self
                    .lifecycle
                    .vm
                    .find_by_request(&Ownership {
                        deployment,
                        request_marker: marker.clone(),
                    })
                    .await?
                    .is_empty()
            {
                return Err(Error::Conflict(
                    "clone appeared before pending enrollment recovery; credentials retained"
                        .into(),
                ));
            }
            self.secrets.cancel_pending_enrollment(&marker).await?;
            let resources = vec![ResourceReport {
                name: name.clone(),
                vm_id: None,
                status: ResourceStatus::Ready,
            }];
            return Ok(Report {
                operation: fresh.operation,
                resources,
                capability_evidence: fresh.capability_evidence,
            });
        }
        if let [PlannedAction::RotateMachineCredential { vm }] = fresh.actions.as_slice() {
            let Operation::EnrollVm(name) = &fresh.operation else {
                return Err(Error::InvalidConfig(
                    "machine credential rotation requires explicit enrollment intent".into(),
                ));
            };
            let inventory = fresh
                .inventory
                .as_ref()
                .ok_or_else(|| Error::InvalidConfig("missing inventory".into()))?;
            let deployment = self.lifecycle.deployment(inventory)?;
            if vm.name != *name
                || vm.ownership.deployment != deployment
                || vm.ownership.request_marker != enrollment_marker(&deployment, name)
                || self
                    .lifecycle
                    .existing(inventory, name, false)
                    .await?
                    .as_ref()
                    != Some(vm)
            {
                return Err(Error::Conflict(
                    "rotation target changed since preflight".into(),
                ));
            }
            self.secrets.bind_machine(vm).await?;
            let deadline = Instant::now() + self.lifecycle.deadline.min(Duration::from_secs(480));
            loop {
                if self.secrets.rotate_machine_secret_id(vm).await? {
                    return Ok(Report {
                        operation: fresh.operation,
                        resources: vec![ResourceReport {
                            name: vm.name.clone(),
                            vm_id: Some(vm.id.clone()),
                            status: ResourceStatus::Ready,
                        }],
                        capability_evidence: fresh.capability_evidence,
                    });
                }
                if Instant::now() >= deadline {
                    return Ok(Report {
                        operation: fresh.operation,
                        resources: vec![ResourceReport {
                            name: vm.name.clone(),
                            vm_id: Some(vm.id.clone()),
                            status: ResourceStatus::Pending,
                        }],
                        capability_evidence: fresh.capability_evidence,
                    });
                }
                sleep(Duration::from_secs(2)).await;
            }
        }
        if matches!(plan.operation, Operation::DestroyVm { .. }) {
            let old = plan.actions.iter().find_map(|action| {
                if let PlannedAction::DestroyVm { vm, .. } = action {
                    Some(vm)
                } else {
                    None
                }
            });
            let new = fresh.actions.iter().find_map(|action| {
                if let PlannedAction::DestroyVm { vm, .. } = action {
                    Some(vm)
                } else {
                    None
                }
            });
            if new.is_some() && old != new {
                return Err(Error::Conflict(
                    "destroy target changed since preflight".into(),
                ));
            }
        }
        let inventory = fresh
            .inventory
            .as_ref()
            .ok_or_else(|| Error::InvalidConfig("missing inventory".into()))?;
        let mut resources = Vec::new();
        for action in &fresh.actions {
            match action {
                PlannedAction::ReconcileStage(Stage::Idp) => {
                    self.infrastructure
                        .reconcile_identity(&self.lifecycle.config)
                        .await?;
                    resources.push(ResourceReport {
                        name: "identity-services".into(),
                        vm_id: None,
                        status: ResourceStatus::Ready,
                    });
                }
                PlannedAction::VerifyDependencies(Stage::Idp) => {
                    crate::infra::identity_health(&self.lifecycle.config).await?;
                    resources.push(ResourceReport {
                        name: "identity-services-external".into(),
                        vm_id: None,
                        status: ResourceStatus::Ready,
                    });
                }
                PlannedAction::ReconcileVm { name, .. }
                    if name != &self.lifecycle.config.infra.host =>
                {
                    let report = self.reconcile_machine(inventory, name).await?;
                    let stop = report.status != ResourceStatus::Ready;
                    resources.push(report);
                    if stop {
                        break;
                    }
                }
                PlannedAction::DestroyVm { vm, purge_secrets } => {
                    let current = self.lifecycle.existing(inventory, &vm.name, false).await?;
                    if current.as_ref().is_some_and(|current| current != vm) {
                        return Err(Error::Conflict(
                            "VM changed before credential revocation".into(),
                        ));
                    }
                    self.secrets.bind_machine(vm).await?;
                    revoke_machine(&self.secrets, &vm.id).await?;
                    let deleted = if current.is_some() {
                        let deletion = self
                            .lifecycle
                            .plan(Operation::DestroyVm {
                                name: vm.name.clone(),
                                purge_secrets: false,
                            })
                            .await?;
                        self.lifecycle.apply(deletion).await?.resources
                    } else {
                        if let Some(record) = self
                            .lifecycle
                            .dns
                            .read_exact(&self.lifecycle.fqdn(&vm.name))
                            .await?
                        {
                            if record.vm_id != vm.id || record.deployment != vm.ownership.deployment
                            {
                                return Err(Error::Conflict(
                                    "DNS identity changed during resumed teardown".into(),
                                ));
                            }
                            self.lifecycle.dns.delete_exact(&record).await?;
                        }
                        vec![ResourceReport {
                            name: vm.name.clone(),
                            vm_id: Some(vm.id.clone()),
                            status: ResourceStatus::Ready,
                        }]
                    };
                    if self
                        .lifecycle
                        .existing(inventory, &vm.name, false)
                        .await?
                        .is_some()
                        || self
                            .lifecycle
                            .dns
                            .read_exact(&self.lifecycle.fqdn(&vm.name))
                            .await?
                            .is_some()
                    {
                        return Err(Error::Conflict(
                            "VM or DNS deletion not yet verified; teardown tombstone retained"
                                .into(),
                        ));
                    }
                    self.secrets.complete_teardown(&vm.id).await?;
                    if *purge_secrets {
                        self.secrets.purge_application_secrets(&vm.id).await?;
                    }
                    resources.extend(deleted);
                }
                PlannedAction::ReconcileVm { .. }
                | PlannedAction::VerifyDependencies(Stage::Infra) => {
                    let mut infra_plan = self
                        .lifecycle
                        .plan(Operation::Provision(Stage::Infra))
                        .await?;
                    infra_plan.actions = vec![action.clone()];
                    let infra = self.lifecycle.apply(infra_plan).await?;
                    let ready = infra
                        .resources
                        .iter()
                        .all(|resource| resource.status == ResourceStatus::Ready);
                    resources.extend(infra.resources);
                    if !ready {
                        break;
                    }
                    if self.lifecycle.config.stages.infra.is_enabled()
                        && !self.lifecycle.config.secrets.host.is_empty()
                    {
                        self.infrastructure
                            .reconcile(&self.lifecycle.config)
                            .await?;
                    }
                    let status = self.secrets.seal_status().await?;
                    resources.push(ResourceReport {
                        name: "secrets".into(),
                        vm_id: None,
                        status: if status.initialized && !status.sealed {
                            ResourceStatus::Ready
                        } else {
                            ResourceStatus::Pending
                        },
                    });
                    if !status.initialized || status.sealed {
                        break;
                    }
                }
                PlannedAction::ReadStatus => {
                    resources.extend(
                        self.lifecycle
                            .apply(self.lifecycle.plan(Operation::Status).await?)
                            .await?
                            .resources,
                    );
                    let status = self.secrets.seal_status().await?;
                    resources.push(ResourceReport {
                        name: "secrets".into(),
                        vm_id: None,
                        status: if status.initialized && !status.sealed {
                            ResourceStatus::Ready
                        } else {
                            ResourceStatus::Degraded
                        },
                    });
                }
                _ => {
                    return Err(Error::UnsupportedCapability(
                        "identity stages require phase three".into(),
                    ));
                }
            }
        }
        if matches!(fresh.operation, Operation::Up) {
            resources.extend(
                self.lifecycle
                    .config
                    .vms
                    .iter()
                    .filter(|vm| !vm.enabled.is_enabled())
                    .map(|vm| ResourceReport {
                        name: vm.name.clone(),
                        vm_id: None,
                        status: ResourceStatus::Skipped,
                    }),
            );
        }
        Ok(Report {
            operation: fresh.operation,
            resources,
            capability_evidence: fresh.capability_evidence,
        })
    }
}
