//! Scripted Signal client for end-to-end tests.
//!
//! The client talks to the server over real HTTP, using libsignal for keys and
//! encryption, the way an actual client would. Tests use [`TestServer`] to start
//! a server on a random local port with a temporary data directory, and then
//! drive one or more [`Client`]s against it.

mod client;
mod groups;
mod server;
mod socket;

pub use client::{Account, Client, Identity};
pub use groups::{GroupMember, GroupReply};
pub use server::TestServer;
pub use socket::{Push, Socket};
