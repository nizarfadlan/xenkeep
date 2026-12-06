//! Live verification of the independent Transit seal dependency.
use std::io::Read;

use base64::Engine as _;
use reqwest::Method;
use serde_json::{Value, json};
use xenkeep_core::{Error, Result};

use crate::{
    VaultClient,
    client::{malformed, segments},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitProbe {
    pub cluster_id: String,
    pub latest_key_version: u64,
    pub min_decryption_version: u64,
    pub orphan_periodic_token: bool,
}

fn data(value: &Value) -> &Value {
    value.get("data").unwrap_or(value)
}

fn key_path<'a>(mount: &'a str, action: &'a str, key: &'a str) -> Result<Vec<&'a str>> {
    let mut path =
        segments(mount).map_err(|_| Error::InvalidConfig("invalid Transit mount".into()))?;
    let key = segments(key).map_err(|_| Error::InvalidConfig("invalid Transit key".into()))?;
    if key.len() != 1 {
        return Err(Error::InvalidConfig(
            "Transit key must be one path segment".into(),
        ));
    }
    path.push(action);
    path.push(key[0]);
    Ok(path)
}

impl VaultClient {
    /// Verify the external Transit endpoint, retained key versions, token shape, and a real round trip.
    /// Provider backup and independent bootability still require the operator's separate recovery drill.
    pub async fn verify_transit(
        &self,
        mount: &str,
        key: &str,
        primary_cluster_id: &str,
    ) -> Result<TransitProbe> {
        if primary_cluster_id.is_empty() {
            return Err(Error::Conflict(
                "primary OpenBao cluster identity is unknown".into(),
            ));
        }

        let health = self.api(Method::GET, &["sys", "health"], None).await?;
        let cluster_id = health
            .get("cluster_id")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(malformed)?
            .to_owned();
        if cluster_id == primary_cluster_id {
            return Err(Error::Conflict(
                "Transit and primary OpenBao report the same cluster identity".into(),
            ));
        }

        let key_info = self
            .api(Method::GET, &key_path(mount, "keys", key)?, None)
            .await?;
        let key_info = data(&key_info);
        let latest_key_version = key_info["latest_version"]
            .as_u64()
            .filter(|value| *value > 0)
            .ok_or_else(malformed)?;
        let min_decryption_version = key_info["min_decryption_version"]
            .as_u64()
            .ok_or_else(malformed)?;
        if min_decryption_version > 1
            || key_info["deletion_allowed"].as_bool() != Some(false)
            || key_info["supports_encryption"].as_bool() != Some(true)
            || key_info["supports_decryption"].as_bool() != Some(true)
        {
            return Err(Error::Conflict("Transit key does not retain decryptable versions or support the required operations".into()));
        }

        let token_info = self
            .api(Method::GET, &["auth", "token", "lookup-self"], None)
            .await?;
        let token_info = data(&token_info);
        let orphan_periodic_token = token_info["orphan"].as_bool() == Some(true)
            && token_info["period"]
                .as_u64()
                .is_some_and(|period| period > 0);
        if !orphan_periodic_token {
            return Err(Error::Conflict(
                "Transit credential must be an orphan periodic token".into(),
            ));
        }

        let mut challenge = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut challenge))
            .map_err(|_| Error::Transport("operating-system randomness unavailable".into()))?;
        let plaintext = base64::engine::general_purpose::STANDARD.encode(challenge);
        let encrypted = self
            .api(
                Method::POST,
                &key_path(mount, "encrypt", key)?,
                Some(json!({"plaintext": plaintext})),
            )
            .await?;
        let ciphertext = data(&encrypted)["ciphertext"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(malformed)?;
        let decrypted = self
            .api(
                Method::POST,
                &key_path(mount, "decrypt", key)?,
                Some(json!({"ciphertext": ciphertext})),
            )
            .await?;
        let recovered = data(&decrypted)["plaintext"]
            .as_str()
            .ok_or_else(malformed)?;
        let recovered = base64::engine::general_purpose::STANDARD
            .decode(recovered)
            .map_err(|_| malformed())?;
        if recovered.as_slice() != challenge {
            return Err(Error::Conflict(
                "Transit encrypt/decrypt verification did not round-trip".into(),
            ));
        }
        Ok(TransitProbe {
            cluster_id,
            latest_key_version,
            min_decryption_version,
            orphan_periodic_token,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transit_key_path_rejects_unsafe_or_nested_key_names() {
        assert!(key_path("transit", "encrypt", "openbao-seal").is_ok());
        assert!(key_path("transit/..", "encrypt", "seal").is_err());
        assert!(key_path("transit", "encrypt", "nested/key").is_err());
    }

    #[test]
    fn response_data_accepts_api_envelopes_and_direct_values() {
        let envelope = json!({"data": {"cluster_id": "transit-cluster"}});
        assert_eq!(data(&envelope)["cluster_id"], "transit-cluster");
        let direct = json!({"cluster_id": "transit-cluster"});
        assert_eq!(data(&direct)["cluster_id"], "transit-cluster");
    }
}
