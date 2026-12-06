use std::{collections::BTreeMap, fmt, net::IpAddr, time::Duration};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

macro_rules! identifier {
    ($($name:ident),+ $(,)?) => {$ (
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);
    )+};
}

identifier!(
    VmId,
    DeploymentId,
    CertificateSerial,
    TokenAccessor,
    SecretIdAccessor,
    WrappingTokenAccessor
);

///
/// ```compile_fail
/// use xenkeep_core::SecretValue;
/// fn serialize<T: serde::Serialize>(_: &T) {}
/// serialize(&SecretValue::new(b"credential".to_vec()));
/// ```
/// Owned credential bytes. Not serializable, printable, or implicitly cloned.
pub struct SecretValue(Vec<u8>);

impl SecretValue {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Only transport implementations should expose bytes when encoding a request.
    pub fn expose_at_transport_boundary(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Infra,
    Idp,
    Oidc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    Up,
    Provision(Stage),
    CreateVm(String),
    EnrollVm(String),
    DestroyVm { name: String, purge_secrets: bool },
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ownership {
    pub deployment: DeploymentId,
    pub request_marker: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmPowerState {
    Stopped,
    Running,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmResources {
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub disk_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedVm {
    pub id: VmId,
    pub name: String,
    pub ownership: Ownership,
    pub resources: VmResources,
    pub power_state: VmPowerState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InventorySelection {
    pub pool: String,
    pub template: String,
    pub network: String,
    pub sr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedInventory {
    pub pool_id: String,
    pub template_id: String,
    pub network_id: String,
    pub sr_id: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuestAddress {
    pub address: IpAddr,
    pub network_id: Option<String>,
}

/// The adapter must fail preflight if any requested capability is unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmCapability {
    CustomCloudInit,
    ResourceSizing,
    TransactionalOwnership,
    RequestReconciliation,
    TaskResults,
    Tags,
    GuestAddresses,
    OwnedDiskCleanup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CapabilityEvidence {
    pub swagger_digest: String,
}

#[derive(Debug)]
pub struct CreateVmRequest {
    pub name: String,
    pub inventory: ResolvedInventory,
    pub resources: VmResources,
    pub ownership: Ownership,
    // Cloud-init may contain a one-use wrapping credential; never serialize it.
    pub cloud_init: SecretValue,
    pub network_config: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedDnsRecord {
    pub fqdn: String,
    pub address: IpAddr,
    pub vm_id: VmId,
    pub deployment: DeploymentId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretPath {
    pub mount: String,
    pub path: String,
}

#[derive(Debug)]
pub struct KvEntry {
    pub version: u64,
    pub fields: BTreeMap<String, SecretValue>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealStatus {
    pub initialized: bool,
    pub sealed: bool,
    pub threshold: u32,
    pub progress: u32,
}

#[derive(Debug)]
pub struct BootstrapRequest {
    pub recovery_seal: bool,
}

#[derive(Debug)]
pub struct BootstrapOutput {
    pub shares: Vec<SecretValue>,
    pub root_token: SecretValue,
}

#[derive(Debug)]
pub struct EnrollmentRequest {
    pub deployment: DeploymentId,
    pub request_marker: String,
    pub vm_name: String,
    pub fqdn: String,
    pub alt_names: Vec<String>,
    pub management_cidr: ipnet::IpNet,
    pub secret_paths: Vec<SecretPath>,
    pub ssh_principals: Vec<String>,
}

#[derive(Debug)]
pub struct MachineEnrollment {
    pub request_marker: String,
    pub role_id: String,
    pub wrapping_token: SecretValue,
    pub wrapping_accessor: WrappingTokenAccessor,
    pub wrapping_creation_path: String,
    pub expires_in: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevocationHandles {
    pub vm_id: VmId,
    pub pending_wrappers: Vec<WrappingTokenAccessor>,
    pub secret_ids: Vec<SecretIdAccessor>,
    pub tokens: Vec<TokenAccessor>,
    pub certificates: Vec<CertificateSerial>,
}

#[derive(Debug)]
pub struct CertificateRequest {
    pub vm_id: VmId,
    pub fqdn: String,
    pub csr_pem: String,
    pub ttl: Duration,
}

#[derive(Debug)]
pub struct IssuedCertificate {
    pub serial: CertificateSerial,
    pub certificate_pem: String,
    pub ca_chain_pem: Vec<String>,
}

#[derive(Debug)]
pub struct SshSigningRequest {
    pub role: String,
    pub public_key: String,
    pub principals: Vec<String>,
    pub ttl: Duration,
}

#[derive(Debug)]
pub struct RealmResources {
    pub realm: String,
    pub groups: Vec<String>,
    pub clients: Vec<IdentityClient>,
    pub users: Vec<IdentityUser>,
}

#[derive(Debug)]
pub struct IdentityClient {
    pub client_id: String,
    pub confidential: bool,
    pub redirect_uris: Vec<String>,
    pub pkce_s256: bool,
    pub service_account: bool,
    pub secret_path: Option<SecretPath>,
}

#[derive(Debug)]
pub struct IdentityUser {
    pub username: String,
    pub email: String,
    pub groups: Vec<String>,
    pub initial_password: SecretValue,
}

#[derive(Debug)]
pub struct IdentitySecret {
    pub path: SecretPath,
    pub value: SecretValue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Membership {
    pub subject_id: String,
    pub username: String,
    pub groups: Vec<String>,
}

#[derive(Debug)]
pub struct HumanOidcConfig {
    pub issuer: String,
    pub client_secret: SecretValue,
    pub ca_pem: String,
    pub redirect_uris: Vec<String>,
    pub groups: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanToken {
    pub accessor: TokenAccessor,
    pub subject_id: String,
}

/// An allowlisted description, not arbitrary text derived from a transport response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum PlannedAction {
    VerifyDependencies(Stage),
    ReconcileStage(Stage),
    ReconcileVm {
        name: String,
        existing_id: Option<VmId>,
    },
    RecoverPendingEnrollment {
        name: String,
        request_marker: String,
    },
    RotateMachineCredential {
        vm: ManagedVm,
    },
    DestroyVm {
        vm: ManagedVm,
        purge_secrets: bool,
    },
    ReadStatus,
}

/// Contains only public operation inputs and resolved identities, never credentials.
/// Deserialized plans are deliberately unsupported: apply consumes a freshly planned value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Plan {
    pub operation: Operation,
    pub actions: Vec<PlannedAction>,
    pub inventory: Option<ResolvedInventory>,
    pub capability_evidence: Option<CapabilityEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ResourceStatus {
    Ready,
    Skipped,
    Degraded,
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResourceReport {
    pub name: String,
    pub vm_id: Option<VmId>,
    pub status: ResourceStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub operation: Operation,
    pub resources: Vec<ResourceReport>,
    pub capability_evidence: Option<CapabilityEvidence>,
}

/// Stable provisioning identity used to reconcile an interrupted preclone enrollment.
pub fn enrollment_marker(deployment: &DeploymentId, vm_name: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"xenkeep-enrollment\0");
    digest.update(deployment.0.as_bytes());
    digest.update([0]);
    digest.update(vm_name.as_bytes());
    format!("{:x}", digest.finalize())
}

pub fn machine_role(vm_name: &str) -> String {
    format!("vm-{vm_name}")
}

#[cfg(test)]
mod enrollment_marker_tests {
    use super::{DeploymentId, enrollment_marker};

    #[test]
    fn marker_is_stable_and_scoped_to_deployment_and_name() {
        let deployment = DeploymentId("deployment-a".into());
        let marker = enrollment_marker(&deployment, "app01");
        assert_eq!(marker, enrollment_marker(&deployment, "app01"));
        assert_ne!(
            marker,
            enrollment_marker(&DeploymentId("deployment-b".into()), "app01")
        );
        assert_ne!(marker, enrollment_marker(&deployment, "app02"));
    }
}
