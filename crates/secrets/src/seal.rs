//! Read-only seal status evidence for recovery.
use reqwest::Method;
use serde_json::Value;
use xenkeep_core::{Error, Result};

use crate::{VaultClient, client::malformed};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealMigrationStatus {
    pub seal_type: String,
    pub initialized: bool,
    pub sealed: bool,
    pub migration: bool,
    pub recovery_seal: bool,
    pub threshold: u32,
    pub shares: u32,
    pub progress: u32,
    /// Sealed nodes need not expose a cluster ID; do not invent one.
    pub cluster_id: Option<String>,
}

fn parse_status(value: &Value) -> Result<SealMigrationStatus> {
    let number = |key: &str| {
        value[key]
            .as_u64()
            .and_then(|value| u32::try_from(value).ok())
            .ok_or_else(malformed)
    };
    let seal_type = value["type"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(malformed)?
        .to_owned();
    if value["storage_type"].as_str() != Some("raft") {
        return Err(Error::UnsupportedCapability(
            "seal migration requires integrated Raft storage".into(),
        ));
    }
    let status = SealMigrationStatus {
        seal_type,
        initialized: value["initialized"].as_bool().ok_or_else(malformed)?,
        sealed: value["sealed"].as_bool().ok_or_else(malformed)?,
        migration: value["migration"].as_bool().ok_or_else(malformed)?,
        recovery_seal: value["recovery_seal"].as_bool().ok_or_else(malformed)?,
        threshold: number("t")?,
        shares: number("n")?,
        progress: number("progress")?,
        cluster_id: match value.get("cluster_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if !id.is_empty() => Some(id.clone()),
            _ => return Err(malformed()),
        },
    };
    if status.initialized
        && (status.threshold == 0
            || status.shares < status.threshold
            || status.progress > status.threshold)
    {
        return Err(malformed());
    }
    Ok(status)
}

impl VaultClient {
    pub async fn seal_migration_status(&self) -> Result<SealMigrationStatus> {
        parse_status(&self.api(Method::GET, &["sys", "seal-status"], None).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sealed_migration_status_keeps_cluster_identity_unknown() {
        let value = json!({"type":"transit","initialized":true,"sealed":true,"migration":true,
            "recovery_seal":true,"t":3,"n":5,"progress":1,"storage_type":"raft"});
        let status = parse_status(&value).unwrap();
        assert!(status.sealed && status.migration);
        assert_eq!(status.progress, 1);
        assert_eq!(status.cluster_id, None);
        let mut incomplete = value;
        incomplete.as_object_mut().unwrap().remove("migration");
        assert!(parse_status(&incomplete).is_err());
    }
}
