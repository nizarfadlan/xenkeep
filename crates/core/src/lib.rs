//! Shared configuration and consumer-facing provisioning contracts.

pub mod access;
pub mod backend;
pub mod backup;
pub mod config;
pub mod dns;
pub mod engine;
pub mod enrollment;
pub mod hardening;
pub mod infra;
pub mod model;
pub mod pins;
pub mod ssh;

pub use config::Config;
pub use engine::Engine;
pub use model::*;

pub type Result<T> = std::result::Result<T, Error>;

/// Messages must contain only safe context, never response bodies or credentials.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("secrets backend is sealed: {0}")]
    Sealed(String),
    #[error("unsupported capability: {0}")]
    UnsupportedCapability(String),
    #[error("ambiguous outcome: {0}")]
    AmbiguousOutcome(String),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("transport failure: {0}")]
    Transport(String),
}
