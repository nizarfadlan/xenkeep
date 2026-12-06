//! Documented integrated-storage APIs; a successful join is not proof of unseal or quorum.
use std::collections::BTreeSet;

use reqwest::Method;
use serde_json::{Value, json};
use url::Url;
use xenkeep_core::{Error, Result};

use crate::{VaultClient, client::malformed};
pub use xenkeep_core::hardening::{RaftServer, RaftStatus};

#[derive(Debug)]
pub struct RaftJoinRequest {
    pub node_id: String,
    /// Exact advertised Raft cluster address, including port 8201, not the API address.
    pub cluster_address: String,
    pub leader_ca_cert: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaftJoinOutcome {
    AlreadyJoined,
    /// Shamir join still requires the leader's unseal shares on the joining node.
    AcceptedPendingReadiness,
}

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn cluster_address(value: &str) -> Result<()> {
    let url = Url::parse(&format!("https://{value}")).map_err(|_| malformed())?;
    if url.host_str().is_none()
        || url.port().is_none()
        || url.path() != "/"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(malformed());
    }
    Ok(())
}

fn required_string(value: &Value, key: &str) -> Result<String> {
    value[key]
        .as_str()
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
        .ok_or_else(malformed)
}

fn parse_configuration(value: &Value) -> Result<RaftStatus> {
    let config = &value["data"]["config"];
    let mut servers = Vec::new();
    let mut ids = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for server in config["servers"]
        .as_array()
        .filter(|servers| !servers.is_empty())
        .ok_or_else(malformed)?
    {
        let node_id = required_string(server, "node_id")?;
        let address = required_string(server, "address")?;
        cluster_address(&address)?;
        if !safe_id(&node_id) || !ids.insert(node_id.clone()) || !addresses.insert(address.clone())
        {
            return Err(malformed());
        }
        servers.push(RaftServer {
            node_id,
            address,
            leader: server["leader"].as_bool().ok_or_else(malformed)?,
            voter: server["voter"].as_bool().ok_or_else(malformed)?,
            healthy: None,
        });
    }
    let status = RaftStatus {
        configuration_index: config["index"].as_u64().ok_or_else(malformed)?,
        servers,
        healthy: None,
        failure_tolerance: None,
    };
    // No elected leader is a reportable degraded state; contradictory leaders are malformed.
    if status.servers.iter().filter(|server| server.leader).count() > 1
        || status
            .servers
            .iter()
            .any(|server| server.leader && !server.voter)
    {
        return Err(malformed());
    }
    status.quorum_size()?;
    Ok(status)
}

fn apply_autopilot(status: &mut RaftStatus, response: &Value) -> Result<()> {
    let state = response.get("data").unwrap_or(response);
    let leader = state["leader"].as_str().ok_or_else(malformed)?;
    let voters = state["voters"].as_array().ok_or_else(malformed)?;
    let voters: BTreeSet<&str> = voters
        .iter()
        .map(|value| value.as_str().ok_or_else(malformed))
        .collect::<Result<_>>()?;
    let configured: BTreeSet<&str> = status
        .servers
        .iter()
        .filter(|server| server.voter)
        .map(|server| server.node_id.as_str())
        .collect();
    let health_servers = state["servers"].as_object().ok_or_else(malformed)?;
    let configured_leader = status
        .servers
        .iter()
        .find(|server| server.leader)
        .map(|server| server.node_id.as_str());
    if voters != configured
        || health_servers.len() != status.servers.len()
        || configured_leader != (!leader.is_empty()).then_some(leader)
    {
        return Err(Error::Conflict(
            "Raft configuration changed during health observation; read status again".into(),
        ));
    }
    for server in &mut status.servers {
        let health = health_servers.get(&server.node_id).ok_or_else(malformed)?;
        if health["id"].as_str() != Some(server.node_id.as_str())
            || health["address"].as_str() != Some(server.address.as_str())
        {
            return Err(malformed());
        }
        let healthy = health["healthy"].as_bool().ok_or_else(malformed)?;
        let alive = health["node_status"].as_str().ok_or_else(malformed)? == "alive";
        server.healthy = Some(healthy && alive);
    }
    status.healthy = Some(state["healthy"].as_bool().ok_or_else(malformed)?);
    status.failure_tolerance = Some(
        state["failure_tolerance"]
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(malformed)?,
    );
    Ok(())
}

fn already_joined(status: &RaftStatus, request: &RaftJoinRequest) -> Result<bool> {
    let by_id = status
        .servers
        .iter()
        .find(|server| server.node_id == request.node_id);
    let by_address = status
        .servers
        .iter()
        .find(|server| server.address == request.cluster_address);
    match (by_id, by_address) {
        (Some(node), Some(address)) if node == address && node.voter => Ok(true),
        (None, None) => Ok(false),
        _ => Err(Error::Conflict(
            "Raft node ID/address conflicts with existing membership".into(),
        )),
    }
}

fn parse_join_response(response: &Value) -> Result<()> {
    if response.get("data").unwrap_or(response)["joined"].as_bool() == Some(true) {
        Ok(())
    } else {
        Err(Error::Conflict(
            "Raft join was not acknowledged; inspect joining-node seal status before retry".into(),
        ))
    }
}

impl VaultClient {
    /// Read authenticated configuration and Autopilot. Missing Autopilot leaves availability unknown.
    pub async fn raft_status(&self) -> Result<RaftStatus> {
        let config = self
            .api(
                Method::GET,
                &["sys", "storage", "raft", "configuration"],
                None,
            )
            .await?;
        let mut status = parse_configuration(&config)?;
        if let Some(bytes) = self
            .raw(
                Method::GET,
                &["sys", "storage", "raft", "autopilot", "state"],
                None,
                None,
                false,
                None,
            )
            .await?
        {
            let state = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
            apply_autopilot(&mut status, &state)?;
        }
        Ok(status)
    }

    /// Call on the joining node. Observe the authenticated leader before writing, never blindly retry.
    /// An ambiguous response is reconciled once through exact membership, not a second join POST.
    pub async fn raft_join(
        &self,
        leader: &VaultClient,
        request: &RaftJoinRequest,
    ) -> Result<RaftJoinOutcome> {
        if !safe_id(&request.node_id)
            || cluster_address(&request.cluster_address).is_err()
            || self.addr == leader.addr
        {
            return Err(Error::InvalidConfig(
                "Raft join requires a distinct node and safe node ID/cluster address".into(),
            ));
        }
        if let Some(pem) = &request.leader_ca_cert
            && reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_or(true, |certificates| certificates.is_empty())
        {
            return Err(Error::InvalidConfig(
                "Raft leader CA bundle is invalid".into(),
            ));
        }
        let status = leader.raft_status().await?;
        status.leader()?;
        if already_joined(&status, request)? {
            return Ok(RaftJoinOutcome::AlreadyJoined);
        }
        let mut body =
            json!({"leader_api_addr": leader.addr.as_str(), "retry": false, "non_voter": false});
        if let Some(certificate) = &request.leader_ca_cert {
            body["leader_ca_cert"] = Value::String(certificate.clone());
        }
        match self
            .api(
                Method::POST,
                &["sys", "storage", "raft", "join"],
                Some(body),
            )
            .await
        {
            Ok(response) => {
                parse_join_response(&response)?;
                Ok(RaftJoinOutcome::AcceptedPendingReadiness)
            }
            Err(error @ Error::AmbiguousOutcome(_)) => {
                if let Ok(status) = leader.raft_status().await
                    && already_joined(&status, request)?
                {
                    return Ok(RaftJoinOutcome::AlreadyJoined);
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };
    use xenkeep_core::SecretValue;

    fn config(joined: bool) -> Value {
        let mut servers = vec![
            json!({"node_id":"infra01","address":"192.0.2.10:8201","leader":true,"voter":true}),
        ];
        if joined {
            servers.push(json!({"node_id":"infra02","address":"192.0.2.11:8201","leader":false,"voter":true}));
        }
        json!({"data":{"config":{"index":3,"servers":servers}}})
    }

    fn fixture(
        responses: Vec<(&'static str, u16, Value)>,
    ) -> (VaultClient, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for (expected, status, value) in responses {
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(error) => panic!("protocol fixture request did not arrive: {error}"),
                    }
                };
                // macOS: accepted sockets inherit the listener's non-blocking mode.
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                let headers = String::from_utf8(request).unwrap();
                assert!(headers.starts_with(expected));
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains("x-vault-token: protected-token\r\n")
                );
                if let Some(length) = headers.lines().find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(str::to_owned)
                }) {
                    let mut body = vec![0; length.trim().parse::<usize>().unwrap()];
                    stream.read_exact(&mut body).unwrap();
                    let body: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(body["retry"], false);
                    assert_eq!(body["non_voter"], false);
                }
                if status == 0 {
                    // Drop a fully received write without its response, as a real connection loss would.
                    continue;
                }
                let body = value.to_string();
                write!(stream, "HTTP/1.1 {status} fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        // Only this in-module protocol fixture bypasses the production HTTPS constructor.
        (
            VaultClient {
                http: reqwest::Client::builder()
                    .timeout(Duration::from_secs(2))
                    .build()
                    .unwrap(),
                addr: Url::parse(&format!("http://{addr}/")).unwrap(),
                token: SecretValue::new(b"protected-token".to_vec()),
                mount: "secret".into(),
                prefix: "test".into(),
                ca_bundle: None,
            },
            handle,
        )
    }

    fn join_request() -> RaftJoinRequest {
        RaftJoinRequest {
            node_id: "infra02".into(),
            cluster_address: "192.0.2.11:8201".into(),
            leader_ca_cert: None,
        }
    }

    #[tokio::test]
    async fn rejected_join_is_an_error_without_retry_or_body_leak() {
        let (leader, leader_server) = fixture(vec![
            (
                "GET /v1/sys/storage/raft/configuration ",
                200,
                config(false),
            ),
            ("GET /v1/sys/storage/raft/autopilot/state ", 404, json!({})),
        ]);
        let (joining, joining_server) = fixture(vec![(
            "POST /v1/sys/storage/raft/join ",
            400,
            json!({"errors":["private-response-value"]}),
        )]);
        let error = joining
            .raft_join(&leader, &join_request())
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Conflict(_)));
        assert!(!error.to_string().contains("private-response-value"));
        leader_server.join().unwrap();
        joining_server.join().unwrap();
    }

    #[tokio::test]
    async fn repeated_join_observes_exact_membership_without_posting() {
        let (leader, server) = fixture(vec![
            ("GET /v1/sys/storage/raft/configuration ", 200, config(true)),
            ("GET /v1/sys/storage/raft/autopilot/state ", 404, json!({})),
        ]);
        let joining = VaultClient::new(
            "https://joining.example.test:8200",
            SecretValue::new(b"protected-token".to_vec()),
            None,
            "secret",
            "test",
        )
        .unwrap();
        assert_eq!(
            joining.raft_join(&leader, &join_request()).await.unwrap(),
            RaftJoinOutcome::AlreadyJoined
        );
        server.join().unwrap();
    }

    #[tokio::test]
    async fn join_acknowledgement_does_not_claim_unseal_or_ha_readiness() {
        let (leader, leader_server) = fixture(vec![
            (
                "GET /v1/sys/storage/raft/configuration ",
                200,
                config(false),
            ),
            ("GET /v1/sys/storage/raft/autopilot/state ", 404, json!({})),
        ]);
        let (joining, joining_server) = fixture(vec![(
            "POST /v1/sys/storage/raft/join ",
            200,
            json!({"joined":true}),
        )]);
        assert_eq!(
            joining.raft_join(&leader, &join_request()).await.unwrap(),
            RaftJoinOutcome::AcceptedPendingReadiness
        );
        leader_server.join().unwrap();
        joining_server.join().unwrap();
    }

    #[tokio::test]
    async fn lost_join_response_reconciles_membership_without_replaying_the_post() {
        let (leader, leader_server) = fixture(vec![
            (
                "GET /v1/sys/storage/raft/configuration ",
                200,
                config(false),
            ),
            ("GET /v1/sys/storage/raft/autopilot/state ", 404, json!({})),
            ("GET /v1/sys/storage/raft/configuration ", 200, config(true)),
            ("GET /v1/sys/storage/raft/autopilot/state ", 404, json!({})),
        ]);
        let (joining, joining_server) =
            fixture(vec![("POST /v1/sys/storage/raft/join ", 0, Value::Null)]);
        assert_eq!(
            joining.raft_join(&leader, &join_request()).await.unwrap(),
            RaftJoinOutcome::AlreadyJoined
        );
        leader_server.join().unwrap();
        joining_server.join().unwrap();
    }

    #[test]
    fn incomplete_configuration_or_health_cannot_claim_quorum() {
        let mut status = parse_configuration(&config(false)).unwrap();
        assert_eq!(status.has_quorum(), None);
        assert!(
            apply_autopilot(
                &mut status,
                &json!({"healthy":true,"servers":{},"leader":"infra01","voters":["infra01"]})
            )
            .is_err()
        );
        let mut missing_voter = config(false);
        missing_voter["data"]["config"]["servers"][0]
            .as_object_mut()
            .unwrap()
            .remove("voter");
        assert!(parse_configuration(&missing_voter).is_err());
        assert!(parse_join_response(&json!({"joined":false})).is_err());
        assert!(parse_join_response(&json!({})).is_err());
    }
}
