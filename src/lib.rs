//! Library surface of `ssh-terminal`: the pieces the binary and the
//! integration tests are built from.
//!
//! Most importantly [`ssh::Runner`], which runs shell commands on a remote
//! host over a native (russh) SSH connection, and [`server::TerminalServer`],
//! the MCP server exposing them as a `terminal` tool.

pub mod cli;
pub mod known_hosts;
pub mod output;
pub mod pathmap;
pub mod render;
pub mod server;
pub mod ssh;
pub mod sshconfig;
