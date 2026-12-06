use xenkeep_core::hardening::{RaftServer, RaftStatus};

fn raft() -> RaftStatus {
    RaftStatus {
        configuration_index: 12,
        servers: (1..=3)
            .map(|node| RaftServer {
                node_id: format!("infra0{node}"),
                address: format!("192.0.2.{}:8201", 9 + node),
                leader: node == 1,
                voter: true,
                healthy: Some(true),
            })
            .collect(),
        healthy: Some(true),
        failure_tolerance: Some(1),
    }
}

#[test]
fn quorum_requires_observed_voter_health() {
    let mut status = raft();
    assert_eq!(status.quorum_size().unwrap(), 2);
    assert_eq!(status.has_quorum(), Some(true));
    status.require_three_voter_ha().unwrap();
    status.servers[1].healthy = None;
    assert_eq!(status.has_quorum(), None);
    assert!(status.require_quorum().is_err());
    status.servers[1].healthy = Some(false);
    status.require_quorum().unwrap();
    assert!(status.require_three_voter_ha().is_err());
    status.servers[2].healthy = Some(false);
    assert_eq!(status.has_quorum(), Some(false));
    assert!(status.require_quorum().is_err());
}

#[test]
fn three_voters_without_distinct_identity_or_elected_leader_are_not_ha() {
    let mut status = raft();
    status.servers[0].leader = false;
    assert!(status.require_three_voter_ha().is_err());
    status = raft();
    status.servers[1].node_id = status.servers[0].node_id.clone();
    assert!(status.require_three_voter_ha().is_err());
    status = raft();
    status.servers[2].voter = false;
    assert!(status.require_three_voter_ha().is_err());
}
