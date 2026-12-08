//! Runs the plugin deployments Core places on this runner's pool, each in its own rootless Podman
//! container with its own database, and reports every phase back to Core.
pub mod application;
pub mod bootstrap;
pub mod domain;
pub mod error;
pub mod infrastructure;
