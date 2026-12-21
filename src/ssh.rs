//! Native SSH command execution over [`russh`], with OpenSSH configuration
//! resolution via `russh-config`.
//!
//! A single SSH connection is reused across commands: each command opens a
//! new session channel on the existing connection, reconnecting lazily when
//! the connection has gone away or has been idle for longer than the
//! configured idle limit. Connection-establishment failures are
//! retried once; failures after the exec request was sent are not, so a
//! command is never executed twice.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use russh::keys::{
    self, PrivateKeyWithHashAlg, PublicKeyOrCertificate,
    agent::{AgentIdentity, client::AgentClient},
    known_hosts::check_known_hosts_path,
    ssh_key::PublicKey,
};
use russh::{
    Channel, ChannelMsg, ChannelStream,
    client::{self, Handler},
};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::output::OutputCapture;
use crate::pathmap::{self, PathMapper, PathMappings};
use crate::sshconfig;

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
    /// Replace the reused connection when it has been idle (no command
    /// running) for longer than this. `None` keeps it for as long as it is
    /// alive. Guards against endpoints that silently swap the host behind an
    /// open connection (recreated sandbox or VM, load-balancer failover).
    pub idle_reconnect: Option<Duration>,
    /// Retry attempts after the first when a command could not be delivered
    /// over SSH (0 disables retrying). Rides out endpoints that are briefly
    /// unavailable, e.g. a VM that is still starting.
    pub connect_retries: usize,
    /// Base wait between retry attempts; the wait doubles after each
    /// failure. Retries share the command timeout.
    pub connect_retry_wait: Duration,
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
    /// Signal that terminated the remote command (e.g. `KILL`), if any; the
    /// exit code is then 128 + the signal number, like a POSIX shell's `$?`.
    pub signal: Option<String>,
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
    idle_reconnect: Option<Duration>,
    connect_retries: usize,
    connect_retry_wait: Duration,
    session: Mutex<Option<Session>>,
}

/// An established SSH session: the target connection plus the jump-host
/// handles that must stay alive while the tunnel is in use.
struct Session {
    // Dropped together with the session, closing the tunnels.
    #[allow(
        dead_code,
        reason = "kept alive so jump tunnels outlive the target session"
    )]
    jumps: Vec<client::Handle<ClientHandler>>,
    target: client::Handle<ClientHandler>,
    activity: Arc<Activity>,
}

/// Tracks when a session was last used and how many commands are running on
/// it, so an idle connection can be told apart from a busy one.
struct Activity {
    in_flight: AtomicUsize,
    last_used: std::sync::Mutex<Instant>,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            in_flight: AtomicUsize::new(0),
            last_used: std::sync::Mutex::new(Instant::now()),
        })
    }

    fn touch(&self) {
        *self.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// Idle means no command is running and none finished within `limit`.
    fn idle_longer_than(&self, limit: Duration) -> bool {
        self.in_flight.load(Ordering::SeqCst) == 0
            && self
                .last_used
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .elapsed()
                > limit
    }

    /// Mark a command as running until the guard is dropped, including when
    /// the command future is cancelled by a timeout.
    fn begin(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        self.touch();
        InFlight(Arc::clone(self))
    }
}

struct InFlight(Arc<Activity>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, Ordering::SeqCst);
    }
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
            idle_reconnect: config.idle_reconnect,
            connect_retries: config.connect_retries,
            connect_retry_wait: config.connect_retry_wait,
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
        let script = build_script(&self.remote_shell, cd_token.as_deref(), &human_dir, command);

        let head_lines = line_count(input.head_lines);
        let tail_lines = line_count(input.tail_lines);
        let capture = Arc::new(Mutex::new(OutputCapture::new(
            self.output_limit,
            head_lines,
            tail_lines,
        )));

        let (exit_code, signal, timed_out) =
            match tokio::time::timeout(timeout, self.exec(script, capture.clone())).await {
                Ok(Ok(Exit::Status(code))) => {
                    (i32::try_from(code).unwrap_or(i32::MAX), None, false)
                }
                Ok(Ok(Exit::Signal(name))) => (128 + signal_number(&name), Some(name), false),
                Ok(Err(error)) => return Err(error),
                Err(_) => (-1, None, true),
            };

        let (output, output_omitted) = capture.lock().await.finish();
        Ok(RunOutcome {
            host: self.host.clone(),
            working_directory: human_dir,
            exit_code,
            signal,
            output,
            output_omitted,
            timed_out,
            timeout,
        })
    }

    /// Open a session channel, send the exec request, and drain the channel
    /// into the shared capture.
    async fn exec(&self, script: String, capture: Arc<Mutex<OutputCapture>>) -> Result<Exit> {
        let (mut channel, _in_flight) = self.open_exec_channel(&script).await?;
        let mut exit = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                // stdout and stderr are merged into one stream.
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    capture.lock().await.write(&data);
                }
                ChannelMsg::ExitStatus { exit_status: code } => {
                    exit = Some(Exit::Status(code));
                }
                // Sent instead of an exit status when the remote process was
                // killed by a signal (OOM killer, segfault, `kill -9`).
                ChannelMsg::ExitSignal { signal_name, .. } => {
                    exit = Some(Exit::Signal(signal_display_name(&signal_name)));
                }
                _ => {}
            }
        }
        exit.context("remote command did not report an exit status")
    }

    /// Open a channel and send the exec request, retrying with backoff when
    /// the failure happens before the command could have started. The
    /// returned guard marks the session busy until the command finishes.
    async fn open_exec_channel(&self, script: &str) -> Result<(Channel<client::Msg>, InFlight)> {
        // Fast path: try the cached session if it is still alive and within
        // the idle limit. A failure here means the reused connection went
        // stale rather than the host being down, so drop it and fall through
        // to a fresh connection immediately without backing off or consuming
        // a connect retry.
        {
            let mut session = self.session.lock().await;
            if let (Some(existing), Some(limit)) = (session.as_ref(), self.idle_reconnect)
                && existing.activity.idle_longer_than(limit)
            {
                tracing::debug!(
                    host = %self.host,
                    idle_limit = ?limit,
                    "reconnecting: cached SSH connection exceeded the idle limit"
                );
                *session = None;
            }
            if session
                .as_ref()
                .is_some_and(|existing| !existing.target.is_closed())
            {
                let established = session.as_ref().expect("checked is_some_and above");
                match open_and_exec(&established.target, script).await {
                    Ok(channel) => return Ok((channel, established.activity.begin())),
                    Err(error) => {
                        tracing::debug!(
                            host = %self.host,
                            error = %error,
                            "reconnecting: cached SSH session failed before command could start"
                        );
                        *session = None;
                    }
                }
            }
        }

        let mut last_error = None;
        for attempt in 0..=self.connect_retries {
            if attempt > 0 {
                // The wait doubles after each failure: base, 2*base, 4*base…
                let wait = backoff_wait(self.connect_retry_wait, attempt);
                tracing::debug!(
                    host = %self.host,
                    attempt,
                    wait = ?wait,
                    "retrying: a previous attempt failed before the command could start"
                );
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
            }
            let mut session = self.session.lock().await;
            if session
                .as_ref()
                .is_none_or(|existing| existing.target.is_closed())
            {
                // Establishing the session failed before the command could
                // start, so reconnecting and retrying is safe — the same
                // reasoning as the channel failures below.
                match connect_target(&self.host).await {
                    Ok(established) => *session = Some(established),
                    Err(error) => {
                        last_error = Some(error);
                        *session = None;
                        continue;
                    }
                }
            }
            let established = session.as_ref().expect("session was just established");
            match open_and_exec(&established.target, script).await {
                Ok(channel) => return Ok((channel, established.activity.begin())),
                Err(error) => {
                    last_error = Some(error);
                    *session = None;
                }
            }
        }
        Err(last_error
            .expect("loop ran at least once")
            .context("failed to run remote command"))
    }
}

/// Open a session channel and send the exec request. Any error returned here
/// happened before the command could have started on the remote host.
async fn open_and_exec(
    target: &client::Handle<ClientHandler>,
    script: &str,
) -> Result<Channel<client::Msg>> {
    let channel = target.channel_open_session().await?;
    channel.exec(true, script.to_string()).await?;
    Ok(channel)
}

/// Compute the exponential backoff delay for retry `attempt` (1-based):
/// `base * 2^(attempt - 1)`, saturating instead of overflowing.
fn backoff_wait(base: Duration, attempt: usize) -> Duration {
    let exponent = u32::try_from(attempt.saturating_sub(1)).unwrap_or(u32::MAX);
    base.saturating_mul(2u32.saturating_pow(exponent))
}

fn line_count(lines: Option<i64>) -> usize {
    lines.unwrap_or(0).max(0) as usize
}

/// How a remote command ended.
enum Exit {
    Status(u32),
    /// Signal name without the `SIG` prefix, as SSH transmits it.
    Signal(String),
}

/// The SSH wire name of a signal (RFC 4254 §6.10), e.g. `KILL`.
fn signal_display_name(signal: &russh::Sig) -> String {
    use russh::Sig;
    match signal {
        Sig::ABRT => "ABRT",
        Sig::ALRM => "ALRM",
        Sig::FPE => "FPE",
        Sig::HUP => "HUP",
        Sig::ILL => "ILL",
        Sig::INT => "INT",
        Sig::KILL => "KILL",
        Sig::PIPE => "PIPE",
        Sig::QUIT => "QUIT",
        Sig::SEGV => "SEGV",
        Sig::TERM => "TERM",
        Sig::USR1 => "USR1",
        Sig::Custom(name) => name.as_str(),
    }
    .to_string()
}

/// The Linux number of a signal named as on the SSH wire, so the reported
/// exit code matches the remote shell's `128 + n`. Unknown names map to 0,
/// which yields exit code 128.
fn signal_number(name: &str) -> i32 {
    match name {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "TRAP" => 5,
        "ABRT" => 6,
        "BUS" => 7,
        "FPE" => 8,
        "KILL" => 9,
        "USR1" => 10,
        "SEGV" => 11,
        "USR2" => 12,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "XCPU" => 24,
        "XFSZ" => 25,
        "SYS" => 31,
        _ => 0,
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
    Ok(Session {
        jumps,
        target,
        activity: Activity::new(),
    })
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
async fn establish_stream(host_spec: &str) -> Result<(Stream, Vec<client::Handle<ClientHandler>>)> {
    let (_, host) = split_user(host_spec);
    let config = parse_config(host)?;
    let mut jumps: Vec<client::Handle<ClientHandler>> = Vec::new();

    let stream = match configured(config.host_config.proxy_jump.as_deref()) {
        Some(chain) => {
            tracing::debug!("using ProxyJump chain {chain:?} for {host_spec:?}");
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
                    Stream::Direct(connect_stream(&hop_config).await?)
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
                        .with_context(|| format!("failed to open jump tunnel to {hop:?}"))?;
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
        None => {
            tracing::debug!(
                host = config.host(),
                port = config.port(),
                user = config.user(),
                "opening direct SSH connection"
            );
            Stream::Direct(connect_stream(&config).await?)
        }
    };

    Ok((stream, jumps))
}

/// Parse `~/.ssh/config` for `host`, expanding `Include` directives and
/// tolerating the syntax OpenSSH accepts (global options, `Match` blocks,
/// unknown keywords). See [`crate::sshconfig`].
fn parse_config(host: &str) -> Result<russh_config::Config> {
    sshconfig::resolve(host)
}

/// A `ProxyCommand`/`ProxyJump` value, or `None` when unset or `none`.
///
/// OpenSSH uses `none` to switch a proxy off for specific hosts. It is kept
/// as a value during resolution, so that (first value wins) it still
/// overrides a proxy from a later, more general block.
fn configured(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.eq_ignore_ascii_case("none"))
}

/// Establish the transport stream to `config`'s target: through its
/// `ProxyCommand` (with OpenSSH-compatible token expansion and shell-aware
/// quoting) or via a direct TCP connection.
async fn connect_stream(config: &russh_config::Config) -> Result<russh_config::Stream> {
    if let Some(proxy_command) = configured(config.host_config.proxy_command.as_deref()) {
        let argv = expand_proxy_command(proxy_command, config)?;
        let (program, args) = argv
            .split_first()
            .context("ProxyCommand is empty after token expansion")?;
        tracing::debug!(
            "running ProxyCommand {program:?} with {} argument(s)",
            args.len()
        );
        let child = tokio::process::Command::new(program)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            // Dropping the connection (e.g. an idle reconnect) must not
            // leave the proxy running if it ignores the closed stdin.
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("failed to spawn ProxyCommand {program:?}"))?;
        Ok(russh_config::Stream::Child(child))
    } else {
        russh_config::Stream::tcp_connect((config.host(), config.port()))
            .await
            .map_err(|error| anyhow::anyhow!("failed to connect to {}: {error}", config.host()))
    }
}

/// Expand OpenSSH tokens in a `ProxyCommand` and split it into argv the way a
/// shell would. The host/user are validated first so a crafted destination
/// cannot inject arguments or options (the concern behind CVE-2023-51385).
fn expand_proxy_command(proxy_command: &str, config: &russh_config::Config) -> Result<Vec<String>> {
    let host = config.host();
    let original_host = config.host_name.as_str();
    let user = config.user();
    if ["%h", "%H", "%n"]
        .iter()
        .any(|token| proxy_command.contains(token))
        && !is_safe_token_value(host)
    {
        bail!("hostname {host:?} contains characters not allowed in a ProxyCommand");
    }
    if ["%h", "%H", "%n"]
        .iter()
        .any(|token| proxy_command.contains(token))
        && !is_safe_token_value(original_host)
    {
        bail!("host name {original_host:?} contains characters not allowed in a ProxyCommand");
    }
    if proxy_command.contains("%u") && !is_safe_token_value(&user) {
        bail!("user {user:?} contains characters not allowed in a ProxyCommand");
    }
    let expanded = proxy_command
        .replace("%n", original_host)
        .replace("%h", host)
        .replace("%H", host)
        .replace("%u", &user)
        .replace("%p", &config.port().to_string())
        .replace("%%", "%");
    Ok(shell_split(&expanded))
}

/// True when `value` is safe to substitute into a `ProxyCommand`: it must not
/// start with `-` or contain whitespace, control characters, or shell
/// metacharacters.
fn is_safe_token_value(value: &str) -> bool {
    !value.starts_with('-')
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "'`\"$\\;&<>|(){}".contains(c))
}

/// Split a command string into arguments the way a POSIX shell does for the
/// common cases: whitespace separates, single quotes are literal, double
/// quotes are literal except for backslash escapes, and a backslash outside
/// quotes escapes the next character.
fn shell_split(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                if has_token {
                    args.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            '\'' => {
                has_token = true;
                for quoted in chars.by_ref() {
                    if quoted == '\'' {
                        break;
                    }
                    current.push(quoted);
                }
            }
            '"' => {
                has_token = true;
                while let Some(quoted) = chars.next() {
                    match quoted {
                        '"' => break,
                        '\\' => {
                            if let Some(escaped) = chars.next() {
                                current.push(escaped);
                            }
                        }
                        _ => current.push(quoted),
                    }
                }
            }
            '\\' => {
                has_token = true;
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            _ => {
                current.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(current);
    }
    args
}

/// Split an optional `user@` prefix off a host specification.
fn split_user(host_spec: &str) -> (Option<&str>, &str) {
    match host_spec.split_once('@') {
        Some((user, host)) if !user.is_empty() && !host.is_empty() => (Some(user), host),
        _ => (None, host_spec),
    }
}

/// Authenticate with the configured identity files, then `none` authentication
/// (for proxies/sandboxes that accept it), then the SSH agent. Nothing
/// prompts: passphrase-protected keys that cannot be loaded without a
/// passphrase are skipped with a warning (the non-interactive equivalent of
/// `ssh -o BatchMode=yes`).
async fn authenticate(
    handle: &mut client::Handle<ClientHandler>,
    user: &str,
    config: &russh_config::Config,
) -> Result<()> {
    let mut attempted = false;

    if let Some(files) = config.host_config.identity_file.as_deref() {
        for file in files {
            let path = pathmap::expand_home(&file.to_string_lossy());
            tracing::debug!("trying identity file {path}");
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
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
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

    // Some endpoints accept `none` authentication and handle credentials on
    // the server side — notably the `sbx` proxy behind Docker Sandboxes, whose
    // generated config disables keys and the agent (`IdentityFile /dev/null`,
    // `IdentityAgent none`). Such endpoints can also drop the connection when
    // presented with publickey credentials they did not expect, so `none` is
    // tried before the agent; on hosts that require keys it simply fails and
    // we fall through.
    tracing::debug!("no identity file authenticated; trying 'none' authentication");
    match handle.authenticate_none(user).await {
        Ok(client::AuthResult::Success) => return Ok(()),
        Ok(_) => tracing::debug!("'none' authentication was rejected by the server"),
        Err(error) => tracing::warn!("'none' authentication failed: {error}"),
    }

    tracing::debug!("no identity file authenticated; trying the SSH agent");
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
                            let public_key = PublicKey::new(certificate.public_key().clone(), "");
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
             (tried configured identity files, 'none' authentication, and the SSH agent)",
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
            PublicKeyOrCertificate::Certificate(certificate) => {
                std::borrow::Cow::Owned(PublicKey::new(certificate.public_key().clone(), ""))
            }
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

        // `russh` matches host fields exactly (or via hashed entries), but
        // OpenSSH also accepts `*`/`?` wildcard patterns — which tooling such
        // as Docker Sandboxes relies on (`*.sbx` covers every sandbox with one
        // entry). Check those before giving up.
        if crate::known_hosts::has_wildcard_match(
            &self.hosts,
            self.port,
            &public_key,
            &known_hosts,
        )? {
            return Ok(true);
        }

        bail!(
            "host key for {:?} is not listed in {} — connect once with ssh \
             to trust it, or manage known_hosts out of band",
            self.hosts[0],
            known_hosts.display()
        )
    }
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
        let script = build_script("bash", None, "", "echo 'it '\''s' \"quoted\"");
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

    #[test]
    fn shell_split_handles_quoting() {
        assert_eq!(shell_split("a b c"), vec!["a", "b", "c"]);
        // Single quotes are literal.
        assert_eq!(
            shell_split("sbx ssh proxy 'dev.sbx'"),
            vec!["sbx", "ssh", "proxy", "dev.sbx"]
        );
        // Double quotes are literal except for backslash escapes.
        assert_eq!(
            shell_split(r#""/opt/bin/prog" arg"#),
            vec!["/opt/bin/prog", "arg"]
        );
        // Backslash outside quotes escapes the next character.
        assert_eq!(shell_split(r"a\ b c"), vec!["a b", "c"]);
        // Empty input yields no arguments.
        assert!(shell_split("   ").is_empty());
    }

    fn proxy_config() -> russh_config::Config {
        russh_config::Config {
            host_name: "dev.sbx".to_string(),
            user: None,
            port: None,
            host_config: russh_config::HostConfig {
                hostname: Some("10.0.0.5".to_string()),
                user: Some("alice".to_string()),
                port: Some(2222),
                ..Default::default()
            },
        }
    }

    #[test]
    fn expand_proxy_command_expands_tokens_and_splits() {
        let config = proxy_config();
        // %n is the host as typed; %h/%H the resolved hostname; %u the user;
        // %p the port. Quotes are stripped by the shell-aware split.
        let argv = expand_proxy_command("\"sbx\" ssh proxy '%n'", &config).unwrap();
        assert_eq!(argv, vec!["sbx", "ssh", "proxy", "dev.sbx"]);
        let argv = expand_proxy_command("nc %h %p", &config).unwrap();
        assert_eq!(argv, vec!["nc", "10.0.0.5", "2222"]);
        let argv = expand_proxy_command("run as %u at %H", &config).unwrap();
        assert_eq!(argv, vec!["run", "as", "alice", "at", "10.0.0.5"]);
    }

    #[test]
    fn expand_proxy_command_rejects_unsafe_values() {
        // A hostname with shell metacharacters must not be substituted in.
        let mut config = proxy_config();
        config.host_config.hostname = Some("evil; rm -rf /".to_string());
        let error = expand_proxy_command("nc %h", &config).unwrap_err();
        assert!(
            format!("{error:#}").contains("not allowed in a ProxyCommand"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn is_safe_token_value_rejects_dangerous_input() {
        assert!(is_safe_token_value("dev.sbx"));
        assert!(is_safe_token_value("alice"));
        assert!(!is_safe_token_value("-flag"));
        assert!(!is_safe_token_value("has space"));
        assert!(!is_safe_token_value("has;semicolon"));
        assert!(!is_safe_token_value("has'quote"));
    }

    #[test]
    fn backoff_wait_doubles_and_saturates_without_overflow() {
        let base = Duration::from_secs(1);
        assert_eq!(backoff_wait(base, 1), Duration::from_secs(1));
        assert_eq!(backoff_wait(base, 2), Duration::from_secs(2));
        assert_eq!(backoff_wait(base, 3), Duration::from_secs(4));
        assert_eq!(backoff_wait(Duration::ZERO, 10), Duration::ZERO);
        // Large waits and attempt counts saturate instead of panicking.
        assert_eq!(backoff_wait(Duration::MAX, 2), Duration::MAX);
        assert_eq!(
            backoff_wait(Duration::from_secs(u64::MAX), 2),
            Duration::MAX
        );
        assert_eq!(
            backoff_wait(Duration::from_secs(1), usize::MAX),
            Duration::from_secs(u64::from(u32::MAX))
        );
    }
}
