//! Raft membership and quorum evidence.
use std::collections::BTreeSet;

use crate::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftServer {
    pub node_id: String,
    pub address: String,
    pub leader: bool,
    pub voter: bool,
    /// None means Autopilot did not supply health evidence, not that the node is healthy.
    pub healthy: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftStatus {
    pub configuration_index: u64,
    pub servers: Vec<RaftServer>,
    pub healthy: Option<bool>,
    pub failure_tolerance: Option<usize>,
}

impl RaftStatus {
    pub fn leader(&self) -> Result<&RaftServer> {
        let mut leaders = self.servers.iter().filter(|server| server.leader);
        let leader = leaders
            .next()
            .ok_or_else(|| conflict("Raft leader is unknown"))?;
        if leaders.next().is_some() || !leader.voter {
            return Err(conflict("Raft must report exactly one voting leader"));
        }
        Ok(leader)
    }

    pub fn voter_count(&self) -> usize {
        self.servers.iter().filter(|server| server.voter).count()
    }

    pub fn quorum_size(&self) -> Result<usize> {
        let voters = self.voter_count();
        if voters == 0 {
            return Err(conflict("Raft voter configuration is missing"));
        }
        Ok(voters / 2 + 1)
    }

    pub fn healthy_voters(&self) -> Option<usize> {
        self.servers
            .iter()
            .filter(|server| server.voter)
            .try_fold(0, |count, server| {
                server.healthy.map(|healthy| count + usize::from(healthy))
            })
    }

    /// Configuration alone proves the required majority, not its availability.
    pub fn has_quorum(&self) -> Option<bool> {
        let leader = self.leader().ok()?;
        let leader_healthy = leader.healthy?;
        Some(leader_healthy && self.healthy_voters()? >= self.quorum_size().ok()?)
    }

    pub fn require_quorum(&self) -> Result<()> {
        let mut ids = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        if self.servers.iter().any(|server| {
            server.node_id.is_empty()
                || server.address.is_empty()
                || !ids.insert(&server.node_id)
                || !addresses.insert(&server.address)
        }) {
            return Err(conflict(
                "Raft member identities are incomplete or duplicated",
            ));
        }
        self.leader()?;
        if self.has_quorum() != Some(true) {
            return Err(conflict(
                "Raft requires a healthy voting leader and an observed available majority",
            ));
        }
        Ok(())
    }

    pub fn require_three_voter_ha(&self) -> Result<()> {
        self.require_quorum()?;
        if self.voter_count() != 3
            || self.healthy != Some(true)
            || self.has_quorum() != Some(true)
            || self.healthy_voters() != Some(3)
            || self.failure_tolerance.is_none_or(|value| value < 1)
        {
            return Err(conflict(
                "HA requires three healthy voters, an elected leader and verified quorum",
            ));
        }
        Ok(())
    }
}

fn conflict(message: &str) -> Error {
    Error::Conflict(message.into())
}
