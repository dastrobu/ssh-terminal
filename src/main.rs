//! MCP server that runs shell commands on a remote host over SSH.
//!
//! By default the server speaks MCP over stdio; `--transport http` serves
//! Streamable HTTP on a loopback interface instead. With `--command`, a
//! single command is executed and the rendered result printed (useful for
//! verifying configuration without an MCP client).

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use rmcp::ServiceExt;

use ssh_terminal::cli::{Cli, Settings, Transport};
use ssh_terminal::render;
use ssh_terminal::server;
use ssh_terminal::ssh::{RunInput, Runner, RunnerConfig};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    let settings = cli.to_settings()?;

    // One-shot mode: execute a single command and print the result.
    if let Some(command) = cli.command.clone() {
        return run_oneshot(&settings, &cli, command).await;
    }

    match settings.transport {
        Transport::Stdio => run_stdio(&settings).await,
        Transport::Http => run_http(&settings).await,
    }
}

/// Log to stderr; stdout carries MCP protocol messages in stdio mode.
///
/// `RUST_LOG` takes precedence when set; otherwise `-v` selects debug and
/// `-vv` (or more) selects trace, with `info` as the default.
fn init_logging(verbosity: u8) {
    let default_level = match verbosity {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level)),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
}

fn build_runner(settings: &Settings) -> Result<Arc<Runner>> {
    let runner = Runner::new(RunnerConfig {
        ssh_host: settings.ssh_host.clone(),
        remote_shell: settings.remote_shell.clone(),
        path_mappings: settings.path_mappings.clone(),
        default_cwd: settings.default_cwd.clone(),
        default_timeout: settings.default_timeout,
        output_limit: settings.output_limit,
        allow_unmapped_cwd: settings.allow_unmapped_cwd,
        idle_reconnect: settings.idle_reconnect,
        connect_retries: settings.connect_retries,
        connect_retry_wait: settings.connect_retry_wait,
    })
    .context("failed to initialize SSH runner")?;
    Ok(Arc::new(runner))
}

async fn run_oneshot(settings: &Settings, cli: &Cli, command: String) -> Result<()> {
    let runner = build_runner(settings)?;
    let timeout = cli
        .timeout_ms
        .filter(|millis| *millis > 0)
        .map(std::time::Duration::from_millis);
    let outcome = runner
        .run(RunInput {
            command,
            cwd: cli.cd.clone(),
            timeout,
            head_lines: cli.head_lines,
            tail_lines: cli.tail_lines,
        })
        .await?;

    println!("{}", render::render_result(&outcome));

    match outcome.exit_code {
        _ if outcome.timed_out => anyhow::bail!(
            "remote command timed out after {}",
            render::format_duration(outcome.timeout)
        ),
        255 => anyhow::bail!(
            "SSH failed or remote command on {} exited with code 255",
            outcome.host
        ),
        code if outcome.signal.is_some() => anyhow::bail!(
            "remote command was terminated by signal SIG{} (exit code {code})",
            outcome.signal.as_deref().unwrap_or_default()
        ),
        code if code != 0 => anyhow::bail!("remote command exited with code {code}"),
        _ => Ok(()),
    }
}

async fn run_stdio(settings: &Settings) -> Result<()> {
    let runner = build_runner(settings)?;
    let server = server::TerminalServer::new(runner, settings.host_info.clone());

    tracing::info!(
        "ssh-terminal v{} initialized; remote host: {}",
        env!("CARGO_PKG_VERSION"),
        settings.ssh_host
    );
    tracing::info!("Using STDIO transport");

    // Await protocol startup (the client sends `initialize`), then wait for
    // shutdown. The service handles messages in the background.
    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .context("stdio transport failed")?;
    service.waiting().await.context("service failed")?;
    Ok(())
}

async fn run_http(settings: &Settings) -> Result<()> {
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    };

    let runner = build_runner(settings)?;
    let server = server::TerminalServer::new(runner, settings.host_info.clone());

    tracing::info!(
        "ssh-terminal v{} initialized; remote host: {}",
        env!("CARGO_PKG_VERSION"),
        settings.ssh_host
    );

    // Stateless serving (SEP-2567): no session IDs, plain JSON replies for
    // simple request/response tool calls.
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true),
    );

    let router = axum::Router::new().route_service("/mcp", service);
    let address = format!("{}:{}", settings.bind_host, settings.port);
    let listener = tokio::net::TcpListener::bind((settings.bind_host.as_str(), settings.port))
        .await
        .with_context(|| format!("failed to bind http://{address}"))?;

    tracing::info!("Using HTTP transport, listening on http://{address}/mcp");

    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("HTTP server error")?;
    Ok(())
}
