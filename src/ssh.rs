//! Native SSH command execution over [`russh`], with OpenSSH configuration
//! resolution via `russh-config`.
//!
//! A single SSH connection is reused across commands: each command opens a
//! new session channel on the existing connection, reconnecting lazily when
//! the connection has gone away. Connection-establishment failures are
//! retried once; failures after the exec request was sent are not, so a
//! command is never executed twice.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use russh::keys::{
    self,
    agent::{AgentIdentity, client::AgentClient},
    known_hosts::check_known_hosts_path,
    ssh_key::PublicKey,
    PrivateKeyWithHashAlg, PublicKeyOrCertificate,
};
use russh::{
    Channel, ChannelMsg, ChannelStream,
    client::{self, Handler},
};
use tokio::sync::Mutex;

use crate::output::OutputCapture;
use crate::pathmap::{self, PathMapper, PathMappings};

/// Settings for constructing a [`Runner`].
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    /// SSH destination as typed, e.g. `dev.sbx` or `user@host`.
    pub ssh_host: String,
    /// Shell used on the remote side (`<shell> -lc <command>`).
    pub remote_shell: String,
    /// Raw `hostPrefix=remotePrefix` mapping entries.
    pub path_mappings: Vec<String>,
    /// Host directory used when a call omits `cwd`.
    pub default_cwd: String,
    /// Command timeout when a call omits one.
    pub default_timeout: Duration,
    /// Maximum retained combined output bytes.
    pub output_limit: usize,
    /// Use the host path verbatim when no mapping matches.
    pub allow_unmapped_cwd: bool,
}

/// Describes a single command invocation.
#[derive(Debug, Clone)]
pub struct RunInput {
    pub command: String,
    /// Host working directory; translated through the path mappings.
    pub cwd: Option<String>,
    /// Bounds the command runtime; `None` uses the configured default.
    pub timeout: Option<Duration>,
    /// Retain only the first N lines of combined output (0 disables).
    pub head_lines: Option<i64>,
    /// Retain only the last N lines of combined output (0 disables).
    pub tail_lines: Option<i64>,
}

/// The outcome of a command invocation. A non-zero exit code is a normal
/// result (the command ran and failed), not an infrastructure error.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub host: String,
    /// Human-readable rendering of the remote working directory (empty means
    /// the remote home directory).
    pub working_directory: String,
    pub exit_code: i32,
    pub output: String,
    /// Whether some output was dropped by line selection or the byte limit.
    pub output_omitted: bool,
    pub timed_out: bool,
    /// The effective timeout that was applied.
    pub timeout: Duration,
}

/// Runs shell commands on a remote host over SSH.
pub struct Runner {
    host: String,
    remote_shell: String,
    mapper: PathMapper,
    default_timeout: Duration,
    output_limit: usize,
    session: Mutex<Option<Session>>,
}

/// An established SSH session: the target connection plus the jump-host
/// handles that must stay alive while the tunnel is in use.
struct Session {
    // Dropped together with the session, closing the tunnels.
    #[allow(dead_code, reason = "kept alive so jump tunnels outlive the target session")]
    jumps: Vec<client::Handle<ClientHandler>>,
    target: client::Handle<ClientHandler>,
}

impl Runner {
    pub fn new(config: RunnerConfig) -> Result<Self> {
        let mut mappings = Vec::new();
        for entry in &config.path_mappings {
            match pathmap::parse_mapping(entry) {
                Some(mapping) => mappings.push(mapping),
                None => tracing::warn!(
                    "ignoring invalid --path entry {entry:?} (expected hostPrefix=remotePrefix)"
                ),
            }
        }

        Ok(Self {
            host: config.ssh_host,
            remote_shell: config.remote_shell,
            mapper: PathMapper::new(
                PathMappings::sorted(mappings),
                config.default_cwd,
                config.allow_unmapped_cwd,
            ),
            default_timeout: config.default_timeout,
            output_limit: config.output_limit,
            session: Mutex::new(None),
        })
    }

    /// The configured SSH destination.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The default command timeout applied when a call omits one.
    pub fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    /// The byte cap applied to retained command output.
    pub fn output_limit(&self) -> usize {
        self.output_limit
    }

    /// Execute a command on the remote host and return its combined output.
    ///
    /// An error is returned only for infrastructure failures (empty command,
    /// unmappable working directory, connection or authentication problems).
    /// A command that runs — even with a non-zero exit code or a timeout — is
    /// reported through the [`RunOutcome`].
    pub async fn run(&self, input: RunInput) -> Result<RunOutcome> {
        let command = input.command.trim();
        if command.is_empty() {
            bail!("command is required");
        }

        let timeout = input
            .timeout
            .filter(|timeout| !timeout.is_zero())
            .unwrap_or(self.default_timeout);

        let (cd_token, human_dir) = self.mapper.resolve(input.cwd.as_deref())?;
        let script = build_script(
            &self.remote_shell,
            cd_token.as_deref(),
            &human_dir,
            command,
        );

        let head_lines = line_count(input.head_lines);
        let tail_lines = line_count(input.tail_lines);
        let capture = Arc::new(Mutex::new(OutputCapture::new(
            self.output_limit,
            head_lines,
            tail_lines,
        )));

        let (exit_code, timed_out) =
            match tokio::time::timeout(timeout, self.exec(script, capture.clone())).await {
                Ok(Ok(code)) => (i32::try_from(code).unwrap_or(i32::MAX), false),
                Ok(Err(error)) => return Err(error),
                Err(_) => (-1, true),
            };

        let (output, output_omitted) = capture.lock().await.finish();
        Ok(RunOutcome {
            host: self.host.clone(),
            working_directory: human_dir,
            exit_code,
            output,
            output_omitted,
            timed_out,
            timeout,
        })
    }

    /// Open a session channel, send the exec request, and drain the channel
    /// into the shared capture.
    async fn exec(
        &self,
        script: String,
        capture: Arc<Mutex<OutputCapture>>,
    ) -> Result<u32> {
        let mut channel = self.open_exec_channel(&script).await?;
        let mut exit_status = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                // stdout and stderr are merged into one stream.
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    capture.lock().await.write(&data);
                }
                ChannelMsg::ExitStatus { exit_status: code } => {
                    exit_status = Some(code);
                }
                _ => {}
            }
        }
        exit_status.context("remote command did not report an exit status")
    }

    /// Open a channel and send the exec request, reconnecting once when the
    /// failure happens before the command could have started.
    async fn open_exec_channel(&self, script: &str) -> Result<Channel<client::Msg>> {
        let mut last_error = None;
        for _ in 0..2 {
            let mut session = self.session.lock().await;
            if session
                .as_ref()
                .is_none_or(|session| session.target.is_closed())
            {
                *session = Some(connect_target(&self.host).await?);
            }
            let established = session.as_ref().expect("session was just established");
            match established.target.channel_open_session().await {
                Ok(channel) => match channel.exec(true, script.to_string()).await {
                    Ok(()) => return Ok(channel),
                    // The exec request never reached the server: the command
                    // did not run, so reconnecting and retrying is safe.
                    Err(error) => {
                        last_error = Some(anyhow::Error::new(error));
                        *session = None;
                    }
                },
                Err(error) => {
                    last_error = Some(anyhow::Error::new(error));
                    *session = None;
                }
            }
        }
        Err(last_error
            .expect("loop ran at least once")
            .context("failed to run remote command"))
    }
}

fn line_count(lines: Option<i64>) -> usize {
    lines.unwrap_or(0).max(0) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_without_cd_runs_shell_in_remote_home() {
        let script = build_script("bash", None, "", "uname -a");
        assert_eq!(script, "exec bash -lc 'uname -a'");
    }

    #[test]
    fn script_with_cd_changes_directory_first() {
        let script = build_script(
            "zsh",
            Some("$HOME/code'/repo'"),
            "$HOME/code/repo",
            "ls -la",
        );
        assert_eq!(
            script,
            "cd $HOME/code'/repo' || { printf '%s\\n' 'ssh-terminal: cannot change to directory: $HOME/code/repo' >&2; exit 127; }; exec zsh -lc 'ls -la'"
        );
    }

    #[test]
    fn command_quotes_are_escaped() {
        let script = build_script("bash", None, "", "echo 'it '\\''s' \"quoted\"");
        // The command is wrapped in single quotes with embedded single
        // quotes escaped as '\\''.
        assert!(script.starts_with("exec bash -lc '"), "{script}");
        assert!(script.contains(r"'\''"), "{script}");
    }

    #[test]
    fn split_user_extracts_prefix() {
        assert_eq!(split_user("user@host"), (Some("user"), "host"));
        assert_eq!(split_user("host"), (None, "host"));
        // A leading or trailing @ is not a user prefix.
        assert_eq!(split_user("@host"), (None, "@host"));
        assert_eq!(split_user("user@"), (None, "user@"));
    }
}

/// Assemble the single command string handed to the remote login shell by
/// sshd. The `cd` token is shell-expandable (so remote prefixes like `$HOME`
/// expand remotely) while the command itself is quoted literally.
fn build_script(shell: &str, cd_token: Option<&str>, human_dir: &str, command: &str) -> String {
    let inner = pathmap::single_quote(command);
    match cd_token {
        None => format!("exec {shell} -lc {inner}"),
        Some(token) => {
            let failure = pathmap::single_quote(&format!(
                "ssh-terminal: cannot change to directory: {human_dir}"
            ));
            format!(
                "cd {token} || {{ printf '%s\\n' {failure} >&2; exit 127; }}; \
                 exec {shell} -lc {inner}"
            )
        }
    }
}

// ---------------------------------------------------------------------------
// SSH connection
// ---------------------------------------------------------------------------

/// The transport stream to the next SSH hop: either a direct connection
/// (TCP or `ProxyCommand`, per ssh_config) or a tunnel channel opened
/// through a jump host.
enum Stream {
    Direct(russh_config::Stream),
    Tunnel(ChannelStream<client::Msg>),
}

impl tokio::io::AsyncRead for Stream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Direct(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Stream::Tunnel(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for Stream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Direct(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Stream::Tunnel(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Direct(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Stream::Tunnel(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Direct(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Stream::Tunnel(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// Establish the SSH session for `host_spec`, honoring `~/.ssh/config`
/// (aliases, `HostName`, `User`, `Port`, `IdentityFile`, `ProxyJump`,
/// `ProxyCommand`, `UserKnownHostsFile`, `StrictHostKeyChecking`).
async fn connect_target(host_spec: &str) -> Result<Session> {
    let (stream, jumps) = establish_stream(host_spec).await?;
    let target = dial(host_spec, stream).await?;
    Ok(Session { jumps, target })
}

/// Connect to `host_spec` and authenticate, returning the session handle.
async fn dial(host_spec: &str, stream: Stream) -> Result<client::Handle<ClientHandler>> {
    let (user_override, host) = split_user(host_spec);
    let mut config = parse_config(host)
        .with_context(|| format!("failed to resolve SSH configuration for {host_spec:?}"))?;
    if let Some(user) = user_override {
        // An explicit user@ prefix wins over ssh_config.
        config.user = Some(user.to_string());
    }

    let handler = ClientHandler::new(
        host,
        config.host(),
        config.port(),
        config.host_config.user_known_hosts_file.clone(),
        config.host_config.strict_host_key_checking.unwrap_or(true),
    );
    let client_config = client::Config {
        // Detect dead connections on reused sessions so the next command
        // reconnects instead of failing obscurely.
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        ..Default::default()
    };

    let mut handle = client::connect_stream(Arc::new(client_config), stream, handler)
        .await
        .with_context(|| format!("failed to connect to {:?}", config.host()))?;

    let user = config.user();
    authenticate(&mut handle, &user, &config).await?;
    Ok(handle)
}

/// Establish a stream to `host_spec`, honoring a `ProxyJump` chain, and
/// return the stream plus the jump handles that must stay alive while it is
/// in use.
///
/// Only the top-level host's `ProxyJump` list is honored; each hop is
/// resolved through its own ssh_config `HostName`/`User`/`Port`. A hop that
/// itself declares `ProxyJump` has its jump list ignored (matching how
/// `ssh -J` chains are written out explicitly).
async fn establish_stream(
    host_spec: &str,
) -> Result<(Stream, Vec<client::Handle<ClientHandler>>)> {
    let (_, host) = split_user(host_spec);
    let config = parse_config(host)?;
    let mut jumps: Vec<client::Handle<ClientHandler>> = Vec::new();

    let stream = match config.host_config.proxy_jump.as_deref() {
        Some(chain) => {
            let hops: Vec<String> = chain
                .split(',')
                .map(str::trim)
                .filter(|hop| !hop.is_empty())
                .map(String::from)
                .collect();
            if hops.is_empty() {
                bail!("ProxyJump for {host_spec:?} is empty");
            }

            let mut stream: Option<Stream> = None;
            for (index, hop) in hops.iter().enumerate() {
                let hop_stream: Stream = if index == 0 {
                    // The first hop uses its own ProxyCommand or a plain TCP
                    // connection.
                    let hop_config = parse_config(split_user(hop).1)?;
                    Stream::Direct(
                        hop_config
                            .stream()
                            .await
                            .map_err(clean_config_error)
                            .with_context(|| {
                                format!("failed to open connection to jump host {hop:?}")
                            })?,
                    )
                } else {
                    // Later hops are tunneled from the previous jump.
                    let previous = jumps
                        .last()
                        .context("missing jump handle while establishing ProxyJump")?;
                    let hop_config = parse_config(split_user(hop).1)?;
                    let channel = previous
                        .channel_open_direct_tcpip(
                            hop_config.host().to_string(),
                            u32::from(hop_config.port()),
                            "127.0.0.1",
                            0,
                        )
                        .await
                        .with_context(|| {
                            format!("failed to open jump tunnel to {hop:?}")
                        })?;
                    Stream::Tunnel(channel.into_stream())
                };
                let handle = dial(hop, hop_stream).await?;
                jumps.push(handle);

                if index + 1 == hops.len() {
                    // Tunnel from the last jump to the actual target.
                    let last = jumps
                        .last()
                        .context("missing jump handle while establishing ProxyJump")?;
                    let channel = last
                        .channel_open_direct_tcpip(
                            config.host().to_string(),
                            u32::from(config.port()),
                            "127.0.0.1",
                            0,
                        )
                        .await
                        .with_context(|| {
                            format!("failed to open jump tunnel to {:?}", config.host())
                        })?;
                    stream = Some(Stream::Tunnel(channel.into_stream()));
                }
            }
            stream.context("failed to establish ProxyJump stream")?
        }
        None => Stream::Direct(
            config
                .stream()
                .await
                .map_err(clean_config_error)
                .with_context(|| format!("failed to open connection to {:?}", config.host()))?,
        ),
    };

    Ok((stream, jumps))
}

/// Parse `~/.ssh/config` for `host`, falling back to defaults when the file
/// does not exist.
fn parse_config(host: &str) -> Result<russh_config::Config> {
    match russh_config::parse_home(host) {
        Ok(config) => Ok(config),
        Err(russh_config::Error::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(russh_config::Config::default(host))
        }
        Err(error) => Err(clean_config_error(error)),
    }
}

/// Flatten a `russh-config` error into a readable message. The crate's `Io`
/// variant currently displays as "0" (a thiserror formatting quirk), so the
/// underlying io message is surfaced explicitly instead.
fn clean_config_error(error: russh_config::Error) -> anyhow::Error {
    match error {
        russh_config::Error::Io(io) => anyhow::anyhow!("{io}"),
        other => anyhow::anyhow!("{other}"),
    }
}

/// Split an optional `user@` prefix off a host specification.
fn split_user(host_spec: &str) -> (Option<&str>, &str) {
    match host_spec.split_once('@') {
        Some((user, host)) if !user.is_empty() && !host.is_empty() => (Some(user), host),
        _ => (None, host_spec),
    }
}

/// Authenticate with the configured identity files, then the SSH agent.
/// Nothing prompts: passphrase-protected keys that cannot be loaded without
/// a passphrase are skipped with a warning (the non-interactive equivalent
/// of `ssh -o BatchMode=yes`).
async fn authenticate(
    handle: &mut client::Handle<ClientHandler>,
    user: &str,
    config: &russh_config::Config,
) -> Result<()> {
    let mut attempted = false;

    if let Some(files) = config.host_config.identity_file.as_deref() {
        for file in files {
            let path = pathmap::expand_home(&file.to_string_lossy());
            let key = match keys::load_secret_key(&path, None) {
                Ok(key) => key,
                Err(error) => {
                    tracing::warn!("skipping identity file {path}: {error}");
                    continue;
                }
            };
            let hash_alg = rsa_hash_alg(handle, key.public_key()).await;
            attempted = true;
            match handle
                .authenticate_publickey(
                    user,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
            {
                Ok(client::AuthResult::Success) => return Ok(()),
                Ok(_) => continue,
                Err(error) => {
                    tracing::warn!("identity file {path} was rejected: {error}");
                    continue;
                }
            }
        }
    }

    if let Some(mut agent) = connect_agent().await {
        match agent.request_identities().await {
            Err(error) => {
                tracing::warn!("SSH agent: cannot list identities: {error}");
            }
            Ok(identities) => {
                for identity in identities {
                    attempted = true;
                    let result = match identity {
                        AgentIdentity::PublicKey { key, .. } => {
                            let hash_alg = rsa_hash_alg(handle, &key).await;
                            handle
                                .authenticate_publickey_with(
                                    user,
                                    key.clone(),
                                    hash_alg,
                                    &mut agent,
                                )
                                .await
                        }
                        AgentIdentity::Certificate { certificate, .. } => {
                            let public_key =
                                PublicKey::new(certificate.public_key().clone(), "");
                            let hash_alg = rsa_hash_alg(handle, &public_key).await;
                            handle
                                .authenticate_certificate_with(
                                    user,
                                    certificate.clone(),
                                    hash_alg,
                                    &mut agent,
                                )
                                .await
                        }
                    };
                    match result {
                        Ok(result) if result.success() => return Ok(()),
                        Ok(_) => continue,
                        Err(error) => {
                            tracing::warn!("SSH agent signing failed: {error}");
                            continue;
                        }
                    }
                }
            }
        }
    }

    if attempted {
        bail!(
            "SSH authentication failed for user {user:?} on {:?} \
             (tried configured identity files and the SSH agent)",
            config.host()
        );
    }
    bail!(
        "SSH authentication failed for user {user:?} on {:?}: \
         no identity files configured and no usable SSH agent",
        config.host()
    );
}

/// For RSA keys, pick the best signature hash the server supports; other key
/// types ignore the hash algorithm.
async fn rsa_hash_alg(
    handle: &client::Handle<ClientHandler>,
    key: &PublicKey,
) -> Option<russh::keys::HashAlg> {
    if !key.algorithm().is_rsa() {
        return None;
    }
    match handle.best_supported_rsa_hash().await {
        Ok(hash_alg) => hash_alg.flatten(),
        Err(error) => {
            tracing::warn!("cannot determine supported RSA hash algorithm: {error}");
            None
        }
    }
}

#[cfg(unix)]
async fn connect_agent() -> Option<AgentClient<tokio::net::UnixStream>> {
    AgentClient::connect_env().await.ok()
}

#[cfg(windows)]
async fn connect_agent() -> Option<AgentClient<tokio::net::windows::named_pipe::NamedPipeClient>> {
    AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
        .await
        .ok()
}

// ---------------------------------------------------------------------------
// Host key verification
// ---------------------------------------------------------------------------

/// Client handler that verifies the server host key against `known_hosts`.
struct ClientHandler {
    /// Hostnames to look up: the alias as typed and the resolved hostname.
    hosts: Vec<String>,
    port: u16,
    known_hosts_file: Option<PathBuf>,
    strict: bool,
}

impl ClientHandler {
    fn new(
        typed_host: &str,
        resolved_host: &str,
        port: u16,
        known_hosts_file: Option<PathBuf>,
        strict: bool,
    ) -> Self {
        let mut hosts = vec![typed_host.to_string()];
        if resolved_host != typed_host && !hosts.iter().any(|host| host == resolved_host) {
            hosts.push(resolved_host.to_string());
        }
        Self {
            hosts,
            port,
            known_hosts_file,
            strict,
        }
    }
}

impl Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        if !self.strict {
            return Ok(true);
        }

        let public_key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => std::borrow::Cow::Borrowed(key),
            PublicKeyOrCertificate::Certificate(certificate) => std::borrow::Cow::Owned(
                PublicKey::new(certificate.public_key().clone(), ""),
            ),
        };

        let known_hosts = match &self.known_hosts_file {
            Some(file) => file.clone(),
            None => pathmap::home_dir()
                .context("cannot determine the home directory for known_hosts")?
                .join(".ssh")
                .join("known_hosts"),
        };

        for host in &self.hosts {
            match check_known_hosts_path(host, self.port, &public_key, &known_hosts) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(error) => bail!(
                    "host key for {host:?} does not match the key recorded in {}: {error}",
                    known_hosts.display()
                ),
            }
        }

        bail!(
            "host key for {:?} is not listed in {} — connect once with ssh \
             to trust it, or manage known_hosts out of band",
            self.hosts[0],
            known_hosts.display()
        )
    }
}