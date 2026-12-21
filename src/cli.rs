//! Command-line interface and validated server settings.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use anyhow::{Result, bail};
use clap::{Parser, ValueEnum};

use crate::pathmap;

/// MCP transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum Transport {
    /// Speak MCP over stdin/stdout (the default).
    #[default]
    Stdio,
    /// Serve MCP over Streamable HTTP on a loopback interface.
    Http,
}

#[derive(Parser)]
#[command(
    name = "ssh-terminal",
    version,
    about = "Run shell commands on a remote host over SSH and expose them as an MCP terminal tool",
    long_about = None
)]
pub struct Cli {
    /// Transport protocol for the MCP server
    #[arg(long, value_enum, default_value_t = Transport::Stdio)]
    pub transport: Transport,

    /// Raise log verbosity on stderr: -v for debug, -vv for trace.
    /// `RUST_LOG` overrides this when set.
    #[arg(long, short, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// SSH destination to run commands on, e.g. 'dev.sbx' or 'user@host'
    /// (resolved through ~/.ssh/config)
    #[arg(long, value_name = "HOST", required = true)]
    pub ssh: String,

    /// Host-to-remote path mapping 'hostPrefix=remotePrefix' (repeatable).
    /// The remote prefix may use remote shell constructs like $HOME.
    #[arg(long, value_name = "HOST=REMOTE")]
    pub path: Vec<String>,

    /// Shell used to run commands on the remote host
    #[arg(long, value_name = "SHELL", default_value = "bash")]
    pub shell: String,

    /// HTTP port (only used with --transport=http)
    #[arg(long, default_value_t = 8686)]
    pub port: u16,

    /// HTTP bind host: 'localhost' or a loopback IP address
    /// (only used with --transport=http)
    #[arg(long, value_name = "HOST", default_value = "127.0.0.1")]
    pub bind: String,

    /// Free-form description of the remote host (OS, package manager, ...)
    /// appended to the terminal tool description
    #[arg(long, value_name = "TEXT")]
    pub host_info: Option<String>,

    /// Host directory used when a call omits cd
    /// (defaults to the process working directory)
    #[arg(long, value_name = "DIR")]
    pub default_cwd: Option<String>,

    /// Default command timeout in seconds
    #[arg(long, default_value_t = 120)]
    pub timeout: u64,

    /// Reconnect instead of reusing the SSH connection when no command ran
    /// for this many seconds (0 keeps it while it is alive). Picks up a host
    /// that was replaced behind the open connection, e.g. a recreated VM.
    #[arg(long, value_name = "SECONDS", default_value_t = 60)]
    pub idle_reconnect: u64,

    /// Retry attempts after the first when a command could not be delivered
    /// over SSH (0 disables retrying). Rides out endpoints that are briefly
    /// unavailable, e.g. a VM that is still starting.
    #[arg(long, value_name = "N", default_value_t = 2)]
    pub connect_retries: usize,

    /// Base wait between retry attempts in seconds; the wait doubles after
    /// each failure (0 retries immediately). Retries share the command
    /// timeout.
    #[arg(long, value_name = "SECONDS", default_value_t = 1)]
    pub connect_retry_wait: u64,

    /// Maximum bytes of combined output retained for any call
    /// (hard cap 1 MiB)
    #[arg(long, default_value_t = 16384)]
    pub output_limit: usize,

    /// Use the host path verbatim on the remote when no path mapping matches
    /// (identity mapping) instead of erroring
    #[arg(long)]
    pub allow_unmapped: bool,

    /// Run a single command and print the rendered result instead of starting
    /// the MCP server (one-shot mode)
    #[arg(long, value_name = "COMMAND", requires = "ssh")]
    pub command: Option<String>,

    /// Working directory for one-shot mode
    #[arg(long, value_name = "DIR", requires = "command")]
    pub cd: Option<String>,

    /// Maximum runtime in milliseconds for one-shot mode
    #[arg(long, value_name = "MILLIS", requires = "command")]
    pub timeout_ms: Option<u64>,

    /// Return only the first N lines of combined output (one-shot mode)
    #[arg(long, value_name = "N", requires = "command")]
    pub head_lines: Option<i64>,

    /// Return only the last N lines of combined output (one-shot mode)
    #[arg(long, value_name = "N", requires = "command")]
    pub tail_lines: Option<i64>,
}

/// Validated, normalized settings derived from the CLI.
#[derive(Debug, Clone)]
pub struct Settings {
    pub transport: Transport,
    pub ssh_host: String,
    /// Raw `hostPrefix=remotePrefix` entries; invalid ones are skipped with a
    /// warning when the runner is built.
    pub path_mappings: Vec<String>,
    pub remote_shell: String,
    pub port: u16,
    /// Validated loopback bind address for the HTTP transport.
    pub bind_host: String,
    pub host_info: Option<String>,
    /// Absolute, cleaned host directory used when a call omits `cd`.
    pub default_cwd: String,
    pub default_timeout: Duration,
    pub output_limit: usize,
    pub allow_unmapped_cwd: bool,
    /// `None` reuses the connection for as long as it is alive.
    pub idle_reconnect: Option<Duration>,
    /// Retry attempts after the first when a command could not be delivered.
    pub connect_retries: usize,
    /// Base wait between retry attempts; doubles after each failure.
    pub connect_retry_wait: Duration,
}

const DEFAULT_TIMEOUT_SECONDS: u64 = 120;
const DEFAULT_OUTPUT_LIMIT: usize = 16 * 1024;
const MAX_OUTPUT_LIMIT: usize = 1024 * 1024;

impl Cli {
    pub fn to_settings(&self) -> Result<Settings> {
        let ssh_host = self.ssh.trim();
        if ssh_host.is_empty() {
            bail!("--ssh must not be empty");
        }

        let bind_host = match self.transport {
            Transport::Http => validate_bind_host(&self.bind)?,
            _ => self.bind.clone(),
        };

        let timeout = if self.timeout == 0 {
            Duration::from_secs(DEFAULT_TIMEOUT_SECONDS)
        } else {
            Duration::from_secs(self.timeout)
        };

        let output_limit = match self.output_limit {
            0 => DEFAULT_OUTPUT_LIMIT,
            limit => limit.min(MAX_OUTPUT_LIMIT),
        };

        let default_cwd = match self.default_cwd.as_deref() {
            Some(dir) => pathmap::clean_path(&pathmap::make_absolute(&pathmap::expand_home(dir))),
            None => std::env::current_dir()
                .map(|dir| pathmap::clean_path(&dir.to_string_lossy()))
                .unwrap_or_default(),
        };

        Ok(Settings {
            transport: self.transport,
            ssh_host: ssh_host.to_string(),
            path_mappings: self.path.clone(),
            remote_shell: self.shell.trim().to_string(),
            port: self.port,
            bind_host,
            host_info: self.host_info.clone(),
            default_cwd,
            default_timeout: timeout,
            output_limit,
            allow_unmapped_cwd: self.allow_unmapped,
            idle_reconnect: (self.idle_reconnect > 0)
                .then(|| Duration::from_secs(self.idle_reconnect)),
            connect_retries: self.connect_retries,
            connect_retry_wait: Duration::from_secs(self.connect_retry_wait),
        })
    }
}

/// The HTTP transport has no authentication: accept only loopback bind
/// addresses so no external process can reach the endpoint.
fn validate_bind_host(host: &str) -> Result<String> {
    if host.eq_ignore_ascii_case("localhost") {
        return Ok("127.0.0.1".to_string());
    }
    let ip: IpAddr = host.parse().map_err(|_| {
        anyhow::anyhow!("HTTP bind host {host:?} must be 'localhost' or a loopback IP address")
    })?;
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => Ok(ip.to_string()),
        // Reject IPv4-mapped IPv6 (::ffff:127.0.0.1) and anything else that is
        // not exactly ::1, matching the strictness of a plain loopback check.
        IpAddr::V6(v6) if v6 == IpAddr::V6(Ipv6Addr::LOCALHOST) => Ok(ip.to_string()),
        _ => anyhow::bail!("HTTP bind host {host:?} must be 'localhost' or a loopback IP address"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localhost_maps_to_ipv4_loopback() {
        assert_eq!(validate_bind_host("localhost").unwrap(), "127.0.0.1");
        assert_eq!(validate_bind_host("LOCALHOST").unwrap(), "127.0.0.1");
    }

    #[test]
    fn loopback_ips_are_accepted() {
        assert_eq!(validate_bind_host("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(validate_bind_host("127.8.9.10").unwrap(), "127.8.9.10");
        assert_eq!(validate_bind_host("::1").unwrap(), "::1");
    }

    #[test]
    fn non_loopback_and_mapped_addresses_are_rejected() {
        assert!(validate_bind_host("0.0.0.0").is_err());
        assert!(validate_bind_host("192.168.1.10").is_err());
        assert!(validate_bind_host("::ffff:127.0.0.1").is_err());
        assert!(validate_bind_host("example.com").is_err());
    }

    #[test]
    fn zero_timeout_and_output_limit_fall_back_to_defaults() {
        let cli = Cli {
            transport: Transport::Stdio,
            verbose: 0,
            ssh: "dev".to_string(),
            path: vec![],
            shell: "bash".to_string(),
            port: 8686,
            bind: "127.0.0.1".to_string(),
            host_info: None,
            default_cwd: None,
            timeout: 0,
            output_limit: 0,
            allow_unmapped: false,
            idle_reconnect: 60,
            connect_retries: 2,
            connect_retry_wait: 1,
            command: None,
            cd: None,
            timeout_ms: None,
            head_lines: None,
            tail_lines: None,
        };
        let settings = cli.to_settings().unwrap();
        assert_eq!(settings.default_timeout, Duration::from_secs(120));
        assert_eq!(settings.output_limit, 16 * 1024);
        assert_eq!(settings.idle_reconnect, Some(Duration::from_secs(60)));
        assert_eq!(settings.connect_retries, 2);
        assert_eq!(settings.connect_retry_wait, Duration::from_secs(1));
    }

    #[test]
    fn oversized_output_limit_is_capped() {
        let cli = Cli {
            transport: Transport::Stdio,
            verbose: 0,
            ssh: "dev".to_string(),
            path: vec![],
            shell: "bash".to_string(),
            port: 8686,
            bind: "127.0.0.1".to_string(),
            host_info: None,
            default_cwd: None,
            timeout: 120,
            output_limit: 10 * 1024 * 1024,
            allow_unmapped: false,
            idle_reconnect: 0,
            connect_retries: 0,
            connect_retry_wait: 0,
            command: None,
            cd: None,
            timeout_ms: None,
            head_lines: None,
            tail_lines: None,
        };
        let settings = cli.to_settings().unwrap();
        assert_eq!(settings.output_limit, 1024 * 1024);
        // 0 disables idle reconnects.
        assert_eq!(settings.idle_reconnect, None);
        // 0 disables retrying and the wait.
        assert_eq!(settings.connect_retries, 0);
        assert_eq!(settings.connect_retry_wait, Duration::ZERO);
    }
}
