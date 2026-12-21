//! End-to-end tests that drive [`Runner`] against a real SSH server running
//! in-process (russh server mode).
//!
//! The server accepts only the ephemeral public key generated for the test
//! and executes commands with the local `sh`, so the whole client path —
//! ssh_config resolution, host-key verification, authentication, channel
//! exec, output capture, timeouts, connection reuse — is exercised without
//! depending on a system sshd or network access.
//!
//! Each test gets its own isolated environment (temporary `$HOME` with a
//! `.ssh/config` and `known_hosts`, plus a server on its own port). Because
//! `$HOME` is process-global, the tests are serialized with [`TEST_LOCK`]:
//! only one environment is ever live at a time, so ssh_config resolution
//! never reads another test's files.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::Channel;
use russh::keys::{self, PublicKeyBase64, ssh_key::LineEnding};
use russh::server::{
    self, Auth, ChannelOpenHandle, PublicKeyOffer, Server as _, Session, VerifiedPublicKey,
};
use ssh_terminal::render;
use ssh_terminal::ssh::{RunInput, Runner, RunnerConfig};
use tokio::net::TcpListener;

const TEST_USER: &str = "testuser";
/// Host alias whose known_hosts entry matches the server key.
const GOOD_HOST: &str = "testhost";
/// Host alias whose known_hosts entry records a different key.
const WRONG_KEY_HOST: &str = "badkey";
/// Host alias whose known_hosts file has no entry at all.
const NO_KEY_HOST: &str = "nokey";
/// Host alias that opts out (`ProxyCommand none`) of a broken proxy that a
/// later wildcard block configures.
const NO_PROXY_HOST: &str = "noproxy";
/// Host alias reached through a `ProxyCommand` (socat) that keeps running
/// after its stdin closes and records its PID in `proxy.pid`.
const PROXY_HOST: &str = "viaproxy";

/// One isolated test environment: a temporary `$HOME` and a server bound to
/// its own port.
struct TestEnv {
    home: PathBuf,
    /// Number of client connections accepted by this environment's server.
    accepted: Arc<AtomicUsize>,
    /// Connections to refuse before authenticating; set before running.
    refuse_first: Arc<AtomicUsize>,
    /// Kept so the running server is not confused by a dropped handle; the
    /// server task itself runs until the process exits.
    _server: server::RunningServerHandle,
}

impl TestEnv {
    fn runner(&self, host: &str, mappings: &[String], default_cwd: &str) -> Runner {
        self.runner_with_idle(host, mappings, default_cwd, None)
    }

    fn runner_with_idle(
        &self,
        host: &str,
        mappings: &[String],
        default_cwd: &str,
        idle_reconnect: Option<Duration>,
    ) -> Runner {
        Runner::new(RunnerConfig {
            ssh_host: host.to_string(),
            remote_shell: "sh".to_string(),
            path_mappings: mappings.to_vec(),
            default_cwd: default_cwd.to_string(),
            default_timeout: Duration::from_secs(30),
            output_limit: 16384,
            // The test "remote" is this machine, so unmapped directories
            // (like the temp home) simply exist; the unmapped-cwd error is
            // covered by a dedicated test that disables this.
            allow_unmapped_cwd: true,
            idle_reconnect,
            // One retry with no backoff: the behavior these tests were
            // written against; the backoff test configures its own runner.
            connect_retries: 1,
            connect_retry_wait: Duration::ZERO,
        })
        .expect("runner config is valid")
    }

    fn home_str(&self) -> String {
        self.home.to_string_lossy().into_owned()
    }
}

/// The shared async runtime. It is stateless with respect to `$HOME`, so a
/// single one serves every test.
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
/// Serializes the tests so the process-global `$HOME` always belongs to the
/// one test that is running.
static TEST_LOCK: Mutex<()> = Mutex::new(());

fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| tokio::runtime::Runtime::new().expect("test runtime"))
}

/// Take the test lock and build a fresh environment for `label`. The guard
/// must be held for the whole test (it is dropped when the test returns).
fn setup(label: &str) -> (MutexGuard<'static, ()>, TestEnv) {
    let guard = TEST_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let env = runtime().block_on(build_env(label));
    (guard, env)
}

async fn build_env(label: &str) -> TestEnv {
    // Point the process at a throwaway home so ssh_config resolution and the
    // known_hosts fallback never see the developer's real ~/.ssh.
    let home = std::env::temp_dir().join(format!("ssh-terminal-it-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(home.join(".ssh")).expect("create test home");
    unsafe {
        std::env::set_var("HOME", &home);
        // Keep the SSH agent out of the picture: authentication must go
        // through the identity file written below.
        std::env::remove_var("SSH_AUTH_SOCK");
    }

    let server_key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
        .expect("generate server key");
    let client_key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
        .expect("generate client key");
    let wrong_key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
        .expect("generate wrong key");

    let identity = home.join(".ssh").join("id_ed25519");
    std::fs::write(
        &identity,
        client_key
            .to_openssh(LineEnding::LF)
            .expect("encode client key")
            .as_bytes(),
    )
    .expect("write identity file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600))
            .expect("chmod identity");
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let port = listener.local_addr().expect("local addr").port();

    let server_b64 = server_key.public_key().public_key_base64();
    let wrong_b64 = wrong_key.public_key().public_key_base64();
    std::fs::write(
        home.join(".ssh").join("known_hosts"),
        format!("[127.0.0.1]:{port} ssh-ed25519 {server_b64}\n"),
    )
    .expect("write known_hosts");
    std::fs::write(
        home.join(".ssh").join("bad_known_hosts"),
        format!("[127.0.0.1]:{port} ssh-ed25519 {wrong_b64}\n"),
    )
    .expect("write bad_known_hosts");
    std::fs::write(home.join(".ssh").join("empty_known_hosts"), "")
        .expect("write empty_known_hosts");

    // Each host block is written out in full so option precedence between
    // the shared and the per-host blocks never matters.
    let host_block = |host: &str, known_hosts: &str| {
        format!(
            "Host {host}\n\
             \x20   HostName 127.0.0.1\n\
             \x20   Port {port}\n\
             \x20   User {TEST_USER}\n\
             \x20   IdentityFile ~/.ssh/id_ed25519\n\
             \x20   UserKnownHostsFile {known_hosts}\n\n"
        )
    };
    std::fs::write(
        home.join(".ssh").join("config"),
        format!(
            "{}{}{}{}\n    ProxyCommand sh -c 'echo $$ > {}; socat - TCP:127.0.0.1:%p; sleep 30'\n\n\
             {}    ProxyCommand none\n    ProxyJump none\n\n\
             Host noprox*\n    ProxyCommand /nonexistent/proxy %h\n    ProxyJump nonexistent-jump\n",
            host_block(GOOD_HOST, "~/.ssh/known_hosts"),
            host_block(WRONG_KEY_HOST, "~/.ssh/bad_known_hosts"),
            host_block(NO_KEY_HOST, "~/.ssh/empty_known_hosts"),
            host_block(PROXY_HOST, "~/.ssh/known_hosts").trim_end(),
            home.join("proxy.pid").to_string_lossy(),
            host_block(NO_PROXY_HOST, "~/.ssh/known_hosts").trim_end_matches('\n').to_string() + "\n",
        ),
    )
    .expect("write ssh config");

    let accepted = Arc::new(AtomicUsize::new(0));
    let refuse_first = Arc::new(AtomicUsize::new(0));
    let server = TestServer {
        accepted: Arc::clone(&accepted),
        refuse_first: Arc::clone(&refuse_first),
        // The client authenticates with the client key; the server only
        // accepts that one.
        expected_key: client_key.public_key().public_key_bytes(),
    };
    let config = Arc::new(server::Config {
        keys: vec![server_key],
        ..Default::default()
    });
    // `run_on_socket` borrows the server and the listener, but the spawned
    // server task must be 'static, so both are leaked for the lifetime of
    // the process.
    let server: &'static mut TestServer = Box::leak(Box::new(server));
    let listener: &'static TcpListener = Box::leak(Box::new(listener));
    let running = server.run_on_socket(config, listener);
    let handle = running.handle();
    tokio::spawn(async move {
        let _ = running.await;
    });

    TestEnv {
        home,
        accepted,
        refuse_first,
        _server: handle,
    }
}

/// The in-process SSH server: accepts one public key and runs commands with
/// the local `sh`, merging stdout and stderr like an OpenSSH exec session.
#[derive(Clone)]
struct TestServer {
    accepted: Arc<AtomicUsize>,
    expected_key: Vec<u8>,
    /// When positive, the next this many connections fail their handshake
    /// instead of authenticating, simulating an endpoint that is briefly
    /// unavailable.
    refuse_first: Arc<AtomicUsize>,
}

impl server::Server for TestServer {
    type Handler = TestClient;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> TestClient {
        self.accepted.fetch_add(1, Ordering::SeqCst);
        // Consume one queued refusal, if any, for this connection. A CAS
        // loop keeps this correct on every supported Rust version.
        let refuse = loop {
            let left = self.refuse_first.load(Ordering::SeqCst);
            if left == 0 {
                break false;
            }
            if self
                .refuse_first
                .compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break true;
            }
        };
        TestClient {
            expected_key: self.expected_key.clone(),
            refuse,
        }
    }
}

#[derive(Clone)]
struct TestClient {
    expected_key: Vec<u8>,
    /// Fail the handshake for this connection like an endpoint that is not
    /// up yet.
    refuse: bool,
}

impl server::Handler for TestClient {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.refuse {
            // Abort the handshake at the transport level, like a server
            // that is briefly unavailable.
            return Err(russh::Error::Kex);
        }
        // Mirror OpenSSH: only proceed to signature verification for the
        // key we actually authorized.
        if offer.public_key.public_key_bytes() == self.expected_key {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if key.public_key.public_key_bytes() == self.expected_key {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<server::Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let command = String::from_utf8_lossy(data).into_owned();
        let handle = session.handle();
        tokio::spawn(async move {
            let outcome = tokio::process::Command::new("sh")
                .arg("-c")
                .arg(&command)
                .output()
                .await;
            match outcome {
                Ok(output) => {
                    let mut combined = output.stdout;
                    combined.extend_from_slice(&output.stderr);
                    let _ = handle.data(channel, combined).await;
                    // Like sshd: a process killed by a signal reports
                    // exit-signal instead of exit-status.
                    #[cfg(unix)]
                    if let Some(signo) =
                        std::os::unix::process::ExitStatusExt::signal(&output.status)
                    {
                        let signal = match signo {
                            9 => russh::Sig::KILL,
                            15 => russh::Sig::TERM,
                            11 => russh::Sig::SEGV,
                            other => russh::Sig::Custom(other.to_string()),
                        };
                        let _ = handle
                            .exit_signal_request(
                                channel,
                                signal,
                                false,
                                String::new(),
                                String::new(),
                            )
                            .await;
                        let _ = handle.close(channel).await;
                        return;
                    }
                    let code = u32::try_from(output.status.code().unwrap_or(0)).unwrap_or(0);
                    let _ = handle.exit_status_request(channel, code).await;
                }
                Err(_) => {
                    let _ = handle.exit_status_request(channel, 127).await;
                }
            }
            let _ = handle.close(channel).await;
        });
        Ok(())
    }
}

fn input(command: &str) -> RunInput {
    RunInput {
        command: command.to_string(),
        cwd: None,
        timeout: None,
        head_lines: None,
        tail_lines: None,
    }
}

#[test]
fn runs_command_and_captures_output() {
    let (_guard, env) = setup("output");
    runtime().block_on(async {
        let runner = env.runner(GOOD_HOST, &[], &env.home_str());
        let outcome = runner
            .run(input("echo hello && echo oops >&2"))
            .await
            .expect("run");
        assert!(!outcome.timed_out);
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.output.contains("hello"), "{outcome:#?}");
        // stderr is merged into the captured output.
        assert!(outcome.output.contains("oops"), "{outcome:#?}");
        // The rendered footer names the host and the working directory.
        let rendered = render::render_result(&outcome);
        assert!(rendered.contains(GOOD_HOST), "rendered: {rendered}");
        assert!(rendered.contains(&env.home_str()), "rendered: {rendered}");
    });
}

#[test]
fn nonzero_exit_is_a_normal_result() {
    let (_guard, env) = setup("exit");
    runtime().block_on(async {
        let runner = env.runner(GOOD_HOST, &[], &env.home_str());
        let outcome = runner.run(input("exit 3")).await.expect("run");
        assert_eq!(outcome.exit_code, 3);
        assert_eq!(outcome.signal, None);
        assert!(!outcome.timed_out);
    });
}

#[cfg(unix)]
#[test]
fn signal_is_a_normal_result_and_keeps_output() {
    let (_guard, env) = setup("signal");
    runtime().block_on(async {
        let runner = env.runner(GOOD_HOST, &[], &env.home_str());
        // The remote shell kills itself; the server reports exit-signal.
        let outcome = runner
            .run(input("echo before-kill; kill -9 $$"))
            .await
            .expect("a signal is a command result, not an SSH failure");
        assert_eq!(outcome.signal.as_deref(), Some("KILL"), "{outcome:#?}");
        assert_eq!(outcome.exit_code, 128 + 9);
        assert!(outcome.output.contains("before-kill"), "{outcome:#?}");
        let rendered = render::render_result(&outcome);
        assert!(
            rendered.contains("terminated by signal SIGKILL"),
            "{rendered}"
        );
    });
}

#[test]
fn cd_runs_command_in_mapped_directory() {
    let (_guard, env) = setup("cd");
    let host_dir = env.home.join("host");
    let remote_dir = env.home.join("remote");
    std::fs::create_dir_all(&host_dir).expect("create host dir");
    std::fs::create_dir_all(&remote_dir).expect("create remote dir");
    let mapping = format!(
        "{}={}",
        host_dir.to_string_lossy(),
        remote_dir.to_string_lossy()
    );

    runtime().block_on(async {
        let runner = env.runner(GOOD_HOST, &[mapping], &env.home_str());
        let mut call = input("pwd");
        call.cwd = Some(host_dir.to_string_lossy().into_owned());
        let outcome = runner.run(call).await.expect("run");
        assert_eq!(outcome.exit_code, 0);
        assert!(
            outcome
                .output
                .contains(&remote_dir.to_string_lossy().into_owned()),
            "command ran in the mapped remote directory: {outcome:#?}"
        );
    });
}

#[test]
fn timeout_is_reported_and_session_recovers() {
    let (_guard, env) = setup("timeout");
    runtime().block_on(async {
        let runner = env.runner(GOOD_HOST, &[], &env.home_str());

        let mut slow = input("sleep 3");
        slow.timeout = Some(Duration::from_millis(300));
        let outcome = runner.run(slow).await.expect("run");
        assert!(outcome.timed_out, "{outcome:#?}");
        assert_eq!(outcome.exit_code, -1);

        // The reused connection survives the aborted command.
        let outcome = runner.run(input("echo recovered")).await.expect("run");
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.output.contains("recovered"), "{outcome:#?}");
    });
}

#[test]
fn unmapped_cwd_is_an_error() {
    let (_guard, _env) = setup("unmapped");
    runtime().block_on(async {
        // A runner without mappings and without --allow-unmapped must reject
        // a working directory no mapping covers.
        let runner = Runner::new(RunnerConfig {
            ssh_host: GOOD_HOST.to_string(),
            remote_shell: "sh".to_string(),
            path_mappings: vec![],
            default_cwd: "/nowhere/at/all".to_string(),
            default_timeout: Duration::from_secs(30),
            output_limit: 16384,
            allow_unmapped_cwd: false,
            idle_reconnect: None,
            connect_retries: 1,
            connect_retry_wait: Duration::ZERO,
        })
        .expect("runner config is valid");
        let mut call = input("pwd");
        call.cwd = Some("/also/not/mapped".to_string());
        let error = runner.run(call).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("no path mapping matches"),
            "unexpected error: {message}"
        );
    });
}

#[test]
fn reuses_one_connection_across_commands() {
    let (_guard, env) = setup("reuse");
    runtime().block_on(async {
        let runner = env.runner(GOOD_HOST, &[], &env.home_str());
        for _ in 0..3 {
            runner.run(input("true")).await.expect("run");
        }
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            1,
            "three commands must share a single SSH connection"
        );
    });
}

#[test]
fn connection_failure_is_retried() {
    let (_guard, env) = setup("retry");
    runtime().block_on(async {
        // The first connection fails its handshake; the retry must use a
        // second connection instead of surfacing the error.
        env.refuse_first.store(1, Ordering::SeqCst);
        let runner = env.runner(GOOD_HOST, &[], &env.home_str());
        let outcome = runner
            .run(input("echo after-retry"))
            .await
            .expect("the retried connection runs the command");
        assert!(outcome.output.contains("after-retry"), "{outcome:#?}");
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            2,
            "the failed handshake and the successful retry each connect"
        );
    });
}

#[test]
fn retries_back_off_between_attempts() {
    let (_guard, env) = setup("backoff");
    runtime().block_on(async {
        // Refuse the first two handshakes; the third attempt must succeed.
        env.refuse_first.store(2, Ordering::SeqCst);
        let wait = Duration::from_millis(100);
        let runner = Runner::new(RunnerConfig {
            ssh_host: GOOD_HOST.to_string(),
            remote_shell: "sh".to_string(),
            path_mappings: vec![],
            default_cwd: env.home_str(),
            default_timeout: Duration::from_secs(30),
            output_limit: 16384,
            allow_unmapped_cwd: true,
            idle_reconnect: None,
            connect_retries: 2,
            connect_retry_wait: wait,
        })
        .expect("runner config is valid");
        let started = std::time::Instant::now();
        let outcome = runner
            .run(input("echo after-backoff"))
            .await
            .expect("the last attempt runs the command");
        assert!(outcome.output.contains("after-backoff"), "{outcome:#?}");
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            3,
            "each attempt must open its own connection"
        );
        // The waits doubled: 100 ms + 200 ms at minimum.
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(280),
            "backoff waits were skipped: {elapsed:?}"
        );
    });
}

#[test]
fn connect_retries_zero_disables_retrying() {
    let (_guard, env) = setup("no-retries");
    runtime().block_on(async {
        env.refuse_first.store(1, Ordering::SeqCst);
        let runner = Runner::new(RunnerConfig {
            ssh_host: GOOD_HOST.to_string(),
            remote_shell: "sh".to_string(),
            path_mappings: vec![],
            default_cwd: env.home_str(),
            default_timeout: Duration::from_secs(30),
            output_limit: 16384,
            allow_unmapped_cwd: true,
            idle_reconnect: None,
            connect_retries: 0,
            connect_retry_wait: Duration::ZERO,
        })
        .expect("runner config is valid");
        let err = runner
            .run(input("echo never"))
            .await
            .expect_err("connect_retries=0 must not retry a failed connection");
        assert!(
            format!("{err:#}").contains("failed to run remote command"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            1,
            "only the initial connection attempt should be made"
        );
    });
}

#[test]
fn retries_exhausted_returns_error() {
    let (_guard, env) = setup("retries-exhausted");
    runtime().block_on(async {
        env.refuse_first.store(3, Ordering::SeqCst);
        let runner = Runner::new(RunnerConfig {
            ssh_host: GOOD_HOST.to_string(),
            remote_shell: "sh".to_string(),
            path_mappings: vec![],
            default_cwd: env.home_str(),
            default_timeout: Duration::from_secs(30),
            output_limit: 16384,
            allow_unmapped_cwd: true,
            idle_reconnect: None,
            connect_retries: 2,
            connect_retry_wait: Duration::ZERO,
        })
        .expect("runner config is valid");
        let err = runner
            .run(input("echo never"))
            .await
            .expect_err("exhausting all retries must surface the error");
        assert!(
            format!("{err:#}").contains("failed to run remote command"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            3,
            "initial attempt plus two retries"
        );
    });
}

#[test]
fn proxy_none_overrides_a_later_wildcard_proxy() {
    let (_guard, env) = setup("proxynone");
    runtime().block_on(async {
        // The wildcard block after the host's own block configures a broken
        // ProxyCommand and ProxyJump; `none` in the host block must win and
        // connect directly.
        let runner = env.runner(NO_PROXY_HOST, &[], &env.home_str());
        let outcome = runner
            .run(input("echo direct"))
            .await
            .expect("`none` disables the proxy");
        assert!(outcome.output.contains("direct"), "{outcome:#?}");
    });
}

#[test]
fn idle_connection_is_replaced() {
    let (_guard, env) = setup("idle");
    runtime().block_on(async {
        let limit = Duration::from_millis(300);
        let runner = env.runner_with_idle(GOOD_HOST, &[], &env.home_str(), Some(limit));

        runner.run(input("true")).await.expect("run");
        runner.run(input("true")).await.expect("run");
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            1,
            "commands within the idle limit share the connection"
        );

        tokio::time::sleep(limit * 2).await;
        let outcome = runner.run(input("echo fresh")).await.expect("run");
        assert!(outcome.output.contains("fresh"), "{outcome:#?}");
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            2,
            "a command after the idle limit must use a new connection"
        );
    });
}

#[test]
fn busy_connection_is_not_replaced() {
    let (_guard, env) = setup("busy");
    runtime().block_on(async {
        let limit = Duration::from_millis(200);
        let runner = env.runner_with_idle(GOOD_HOST, &[], &env.home_str(), Some(limit));

        // A command running longer than the idle limit keeps the connection
        // busy: a concurrent command started after the limit must reuse it,
        // and the long command must not be cut off.
        let long = runner.run(input("sleep 1 && echo long-done"));
        let concurrent = async {
            tokio::time::sleep(limit * 3).await;
            runner.run(input("echo concurrent")).await
        };
        let (long, concurrent) = tokio::join!(long, concurrent);
        let long = long.expect("long command");
        let concurrent = concurrent.expect("concurrent command");
        assert!(long.output.contains("long-done"), "{long:#?}");
        assert!(concurrent.output.contains("concurrent"), "{concurrent:#?}");

        // Finishing a command counts as use, so the next one right after it
        // reuses the connection too.
        runner.run(input("true")).await.expect("run");
        assert_eq!(
            env.accepted.load(Ordering::SeqCst),
            1,
            "a busy or just-used connection must not be replaced"
        );
    });
}

/// True when `pid` has exited (gone or a zombie awaiting reaping).
fn process_exited(pid: &str) -> bool {
    let output = std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .expect("run ps");
    let stat = String::from_utf8_lossy(&output.stdout);
    stat.trim().is_empty() || stat.trim_start().starts_with('Z')
}

#[test]
fn proxy_command_is_killed_when_connection_is_dropped() {
    if std::process::Command::new("socat")
        .arg("-V")
        .output()
        .is_err()
    {
        eprintln!("skipping: socat is not installed");
        return;
    }
    let (_guard, env) = setup("proxykill");
    runtime().block_on(async {
        let limit = Duration::from_millis(200);
        let runner = env.runner_with_idle(PROXY_HOST, &[], &env.home_str(), Some(limit));

        let outcome = runner.run(input("echo via-proxy")).await.expect("run");
        assert!(outcome.output.contains("via-proxy"), "{outcome:#?}");
        let pid = std::fs::read_to_string(env.home.join("proxy.pid")).expect("proxy pid");
        let pid = pid.trim().to_string();
        assert!(!process_exited(&pid), "proxy {pid} runs while connected");

        // The idle reconnect drops the first connection; its proxy ignores
        // the closed stdin (it sleeps), so only kill-on-drop ends it.
        tokio::time::sleep(limit * 2).await;
        runner.run(input("true")).await.expect("run");
        assert_eq!(env.accepted.load(Ordering::SeqCst), 2);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !process_exited(&pid) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "ProxyCommand {pid} still runs after its connection was dropped"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
}

#[test]
fn changed_host_key_is_rejected() {
    let (_guard, env) = setup("hostkey");
    runtime().block_on(async {
        let runner = env.runner(WRONG_KEY_HOST, &[], &env.home_str());
        let error = runner.run(input("true")).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("does not match the key recorded in"),
            "unexpected error: {message}"
        );
    });
}

#[test]
fn unlisted_host_key_is_rejected() {
    let (_guard, env) = setup("nokey");
    runtime().block_on(async {
        let runner = env.runner(NO_KEY_HOST, &[], &env.home_str());
        let error = runner.run(input("true")).await.unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("is not listed in"),
            "unexpected error: {message}"
        );
    });
}
