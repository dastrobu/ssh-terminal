//! The MCP server exposing the remote `terminal` tool.
//!
//! The tool mirrors the interface of a local terminal tool (`command`, `cd`,
//! `timeout_ms`, `head_lines`, `tail_lines`) so agent prompts and
//! instructions remain valid when this tool is substituted for it.

use std::sync::Arc;
use std::time::Duration;

use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorCode,
    Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool, ToolAnnotations,
};
use rmcp::{ErrorData as McpError, RoleServer, service::RequestContext};
use serde::Deserialize;

use crate::render::{format_duration, render_result};
use crate::ssh::{RunInput, Runner};

const TOOL_NAME: &str = "terminal";

/// Parameters of the `terminal` tool. Field names mirror a local terminal
/// tool so prompt and instruction references remain valid.
#[derive(Debug, Deserialize)]
struct TerminalParams {
    /// The shell command to execute on the remote host.
    command: String,
    /// Working directory (on the host running the editor) in which to run
    /// the command.
    #[serde(default)]
    cd: Option<String>,
    /// Optional maximum runtime in milliseconds; a value <= 0 uses the
    /// server default.
    #[serde(default)]
    timeout_ms: Option<i64>,
    /// Return only the first N lines of combined output.
    #[serde(default)]
    head_lines: Option<i64>,
    /// Return only the last N lines of combined output.
    #[serde(default)]
    tail_lines: Option<i64>,
}

/// MCP server that runs commands on a remote host over SSH.
#[derive(Clone)]
pub struct TerminalServer {
    runner: Arc<Runner>,
    tool: Tool,
}

impl TerminalServer {
    /// Build the server. `host_info` is optional free-form text describing
    /// the remote host (OS, package manager, ...) appended to the tool
    /// description to help the agent behave correctly.
    pub fn new(runner: Arc<Runner>, host_info: Option<String>) -> Self {
        let description = build_description(
            runner.host(),
            runner.default_timeout(),
            runner.output_limit(),
            host_info.as_deref(),
        );
        let mut tool = Tool::default();
        tool.name = TOOL_NAME.into();
        tool.title = Some("Terminal".to_string());
        tool.description = Some(description.into());
        tool.input_schema = Arc::new(tool_input_schema());
        tool.annotations = Some(ToolAnnotations::from_raw(
            Some("Terminal".to_string()),
            Some(false), // read-only: commands may change the remote host
            Some(true),  // destructive
            Some(false), // not idempotent
            Some(true),  // open world
        ));
        Self { runner, tool }
    }
}

impl ServerHandler for TerminalServer {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(
            ServerCapabilities::builder().enable_tools().build(),
        );
        info.server_info = Implementation::new("ssh-terminal", env!("CARGO_PKG_VERSION"));
        info
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult::with_all_items(vec![self.tool.clone()]))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        (name == TOOL_NAME).then(|| self.tool.clone())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if request.name.as_ref() != TOOL_NAME {
            return Err(McpError::new(
                ErrorCode::METHOD_NOT_FOUND,
                format!("unknown tool: {}", request.name),
                None,
            ));
        }

        let arguments = request.arguments.clone().unwrap_or_default();
        let params: TerminalParams =
            serde_json::from_value(serde_json::Value::Object(arguments)).map_err(|error| {
                McpError::invalid_params(format!("invalid arguments: {error}"), None)
            })?;

        let timeout = params
            .timeout_ms
            .filter(|millis| *millis > 0)
            .and_then(|millis| u64::try_from(millis).ok())
            .map(Duration::from_millis);

        match self
            .runner
            .run(RunInput {
                command: params.command,
                cwd: params.cd,
                timeout,
                head_lines: params.head_lines,
                tail_lines: params.tail_lines,
            })
            .await
        {
            Ok(outcome) => {
                let mut result =
                    CallToolResult::success(vec![ContentBlock::text(render_result(&outcome))]);
                // A timeout is reported as a tool-level error; a non-zero
                // exit code is a normal result the agent can read.
                result.is_error = Some(outcome.timed_out);
                Ok(result.into())
            }
            Err(error) => {
                // Infrastructure failures (unmappable directory, SSH
                // problems) are surfaced as tool-level errors so the agent
                // sees the message. `{:#}` renders the whole error chain.
                Ok(CallToolResult::error(vec![ContentBlock::text(format!("{error:#}"))]).into())
            }
        }
    }
}

/// The tool's JSON input schema, written out explicitly so the interface
/// stays stable and matches the parameter docs above.
fn tool_input_schema() -> serde_json::Map<String, serde_json::Value> {
    serde_json::from_value(serde_json::json!({
        "type": "object",
        "properties": {
            "command": {
                "type": "string",
                "description": "The shell command to execute on the remote host"
            },
            "cd": {
                "type": "string",
                "description": "Working directory (on the host running the editor) in which to run the command: a project root or any subdirectory of one, given as an absolute path. Required in multi-repo workspaces so the command runs in the correct repository."
            },
            "timeout_ms": {
                "type": "integer",
                "minimum": 0,
                "description": "Optional maximum runtime in milliseconds. If exceeded, the running command is killed. Defaults to the server's configured timeout."
            },
            "head_lines": {
                "type": "integer",
                "minimum": 0,
                "description": "Return the first N lines of combined output, subject to the output byte cap. Omitted output is not streamed to the user."
            },
            "tail_lines": {
                "type": "integer",
                "minimum": 0,
                "description": "Return the last N lines of combined output, subject to the output byte cap. Omitted output is not streamed to the user."
            }
        },
        "required": ["command"]
    }))
    .expect("tool input schema is valid JSON")
}

/// Assemble a description that tells the agent how this tool behaves:
/// commands run on a remote machine over SSH (not locally), so it must use
/// the remote OS's tooling and pass an absolute `cd` when the workspace
/// spans multiple repositories.
fn build_description(
    host: &str,
    default_timeout: Duration,
    output_limit: usize,
    host_info: Option<&str>,
) -> String {
    let mut description = format!(
        "Executes a shell command on the configured remote host {host:?} over SSH \
         and returns its combined stdout and stderr.\n\n"
    );
    description.push_str(
        "IMPORTANT: The command does NOT run on the local machine where the editor is \
         running. It runs on a separate remote host (typically a sandboxed virtual \
         machine). Use the remote host's operating system, shell, and package manager \
         — do not assume the local OS. Commands that must affect the local machine \
         (for example opening local GUI apps) will not work here.\n\n",
    );
    description.push_str(
        "Working directory: set `cd` to an absolute host path so the command runs in \
         the intended project. In a multi-repository workspace this is required to \
         target the correct repository; the host path is translated to its location \
         on the remote host automatically.\n\n",
    );
    description.push_str(&format!(
        "Execution is synchronous and bounded by a timeout (default {}, overridable \
         per call with `timeout_ms`). Do not start long-running or background \
         processes (servers, watchers, REPLs): the command is aborted on timeout, \
         but a remote process may continue running.\n\n",
        format_duration(default_timeout),
    ));
    description.push_str(&format!(
        "Output handling: at most {output_limit} bytes of combined output are retained \
         (plus a short omission notice and footer). Without line selection, the first \
         bytes are returned. Set `head_lines` and/or `tail_lines` to select the \
         beginning and/or end instead; both share the same byte budget. Very long \
         lines or large line counts may be cut short, and omitted output is marked. \
         The full output is not streamed to you or the user.\n",
    ));
    if let Some(info) = host_info.map(str::trim).filter(|info| !info.is_empty()) {
        description.push_str(&format!("\nRemote host details: {info}\n"));
    }
    description
}