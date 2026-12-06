//! Verified-TLS Keycloak 26.8.2 Admin REST adapter.
mod client;
pub mod grafana;
mod provision;

pub use client::{AdminAuth, Client, discovery_ready};
pub const KEYCLOAK_VERSION: &str = "26.8.2";
