//! Native async consumer contracts; adapters must preserve uncertainty and never replay ambiguous writes.
#![allow(async_fn_in_trait)]

use std::{collections::BTreeMap, net::IpAddr};

use crate::{Result, model::*};

pub trait VmBackend {
    async fn resolve_inventory(&self, selection: &InventorySelection) -> Result<ResolvedInventory>;
    async fn check_capabilities(
        &self,
        inventory: &ResolvedInventory,
        required: &[VmCapability],
    ) -> Result<CapabilityEvidence>;
    /// Includes foreign collisions so callers can fail closed, rather than filtering them out.
    async fn find_by_name(&self, pool_id: &str, name: &str) -> Result<Vec<VmInventoryEntry>>;
    async fn find_by_request(&self, ownership: &Ownership) -> Result<Vec<ManagedVm>>;
    /// Ownership and request marker must be committed atomically with creation.
    async fn create_stopped(&self, request: &CreateVmRequest) -> Result<ManagedVm>;
    async fn start(&self, vm: &ManagedVm) -> Result<()>;
    async fn guest_addresses(&self, vm: &VmId) -> Result<Vec<GuestAddress>>;
    async fn list_owned(&self, deployment: &DeploymentId) -> Result<Vec<ManagedVm>>;
    /// Recheck live ownership and disk exclusivity immediately before deletion.
    /// Foreign/shared/template disks must never be deleted.
    async fn destroy_owned(&self, vm: &ManagedVm) -> Result<()>;
    /// No guessed RBAC/session endpoint is permitted on an unverified appliance.
    async fn reconcile_human_access(
        &self,
        memberships: &[Membership],
        changed_subjects: &[String],
    ) -> Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmInventoryEntry {
    pub id: VmId,
    pub name: String,
    pub managed: Option<ManagedVm>,
}

pub trait DnsBackend {
    /// A foreign record is a conflict, not an absent managed record.
    async fn read_exact(&self, fqdn: &str) -> Result<Option<ManagedDnsRecord>>;
    /// Conditional, atomic update. None means the record must be absent.
    async fn upsert(
        &self,
        expected: Option<&ManagedDnsRecord>,
        desired: &ManagedDnsRecord,
    ) -> Result<()>;
    /// Compare ownership, UUID and address; an already absent record succeeds.
    async fn delete_exact(&self, expected: &ManagedDnsRecord) -> Result<()>;
    async fn resolves_to(&self, fqdn: &str, address: IpAddr) -> Result<bool>;
}

pub trait SecretBackend {
    async fn seal_status(&self) -> Result<SealStatus>;
    /// Never replay ambiguous initialization. Return plaintext custody material only for immediate local encryption.
    async fn bootstrap(&self, request: &BootstrapRequest) -> Result<BootstrapOutput>;
    async fn unseal(&self, share: &SecretValue) -> Result<SealStatus>;
    async fn kv_read(&self, path: &SecretPath) -> Result<Option<KvEntry>>;
    /// CAS is required; preserve unrelated keys and reject a changed version.
    async fn kv_patch(
        &self,
        path: &SecretPath,
        expected_version: u64,
        fields: &BTreeMap<String, SecretValue>,
    ) -> Result<u64>;
    /// Returns the still-pending enrollment for a stable request marker, if one exists.
    async fn find_machine_enrollment(
        &self,
        request_marker: &str,
    ) -> Result<Option<MachineEnrollment>>;
    async fn enroll_machine(&self, request: &EnrollmentRequest) -> Result<MachineEnrollment>;
    /// Persist a one-shot clone claim before XO creation; replay requires explicit recovery.
    async fn begin_machine_creation(&self, request_marker: &str) -> Result<()>;
    /// Cancel only an unbound preclone enrollment after XO proves no VM exists for its marker.
    async fn cancel_pending_enrollment(&self, request_marker: &str) -> Result<()>;
    /// Bind or repair the UUID ledger using the marker ledger as the authority; idempotent.
    async fn bind_machine(&self, vm: &ManagedVm) -> Result<()>;
    /// Begin or finish one explicit wrapped SecretID rotation; false means guest acknowledgement is pending.
    async fn rotate_machine_secret_id(&self, vm: &ManagedVm) -> Result<bool>;
    /// Return the last bound VM identity even after XO deletion, until its tombstone is cleared.
    async fn machine_vm_by_request_marker(&self, request_marker: &str)
    -> Result<Option<ManagedVm>>;
    /// Deny new logins/issuance before collecting and revoking existing handles.
    async fn begin_teardown(&self, vm: &VmId) -> Result<()>;
    /// Reconcile the ledger with authoritative accessor/certificate listings.
    async fn machine_handles(&self, vm: &VmId) -> Result<RevocationHandles>;
    async fn revoke_wrapping_token(&self, accessor: &WrappingTokenAccessor) -> Result<()>;
    async fn revoke_secret_id(&self, vm: &VmId, accessor: &SecretIdAccessor) -> Result<()>;
    async fn revoke_token(&self, accessor: &TokenAccessor) -> Result<()>;
    async fn revoke_certificate(&self, serial: &CertificateSerial) -> Result<()>;
    /// Preserve the tombstone while verifying no active handles remain and resource deletion completed.
    async fn complete_teardown(&self, vm: &VmId) -> Result<()>;
    async fn sign_certificate(&self, request: &CertificateRequest) -> Result<IssuedCertificate>;
    async fn sign_ssh(&self, request: &SshSigningRequest) -> Result<String>;
    async fn configure_oidc(&self, _config: &HumanOidcConfig) -> Result<()> {
        Err(crate::Error::UnsupportedCapability(
            "OIDC auth configuration".into(),
        ))
    }
    /// Enumerate service tokens and resolve the OIDC entity alias to the immutable subject.
    async fn human_tokens(&self) -> Result<Vec<HumanToken>> {
        Err(crate::Error::UnsupportedCapability(
            "OIDC subject-linked token enumeration".into(),
        ))
    }
    /// Snapshot bytes can contain all credentials and must go directly to encrypted backup output.
    async fn snapshot(&self) -> Result<SecretValue>;
    async fn restore_snapshot(&self, snapshot: &SecretValue) -> Result<()>;
    /// Only application history for this VM, after verified teardown; never remove its tombstone early.
    async fn purge_application_secrets(&self, vm: &VmId) -> Result<()>;
}

pub trait IdentityBackend {
    /// Reconcile resources individually without resetting existing passwords or client secrets.
    /// Return each confidential client's current secret for storage at its configured path.
    async fn reconcile_realm(&self, resources: &RealmResources) -> Result<Vec<IdentitySecret>>;
    /// Distinguish an existing user with missing local credential custody before generating a password.
    async fn user_exists(&self, realm: &str, username: &str) -> Result<bool>;
    async fn authoritative_memberships(&self, realm: &str) -> Result<Vec<Membership>>;
    async fn logout_subject(&self, realm: &str, subject_id: &str) -> Result<()>;
}

pub trait DashboardBackend {
    async fn reconcile_human_access(
        &self,
        memberships: &[Membership],
        changed_subjects: &[String],
    ) -> Result<()>;
}
