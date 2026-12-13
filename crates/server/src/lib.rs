//! Self-hostable Signal-compatible server.
//!
//! This crate wires together configuration, storage and the HTTP API into a single
//! process. The binary in `main.rs` is a thin wrapper around it, so that tests can
//! start a server in-process.

pub mod admin;
pub mod api;
pub mod auth;
pub mod base64;
pub mod capabilities;
pub mod cli;
pub mod config;
pub mod dates;
pub mod db;
pub mod delivery;
pub mod external;
pub mod files;
pub mod group_send;
pub mod groups;
pub mod identifiers;
pub mod keys;
pub mod limits;
pub mod linking;
pub mod mailbox;
pub mod provisioning;
pub mod turn;
pub mod upload;
pub mod verification;
