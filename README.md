# ssh-terminal

An [MCP](https://modelcontextprotocol.io) server that executes shell commands on
a **remote host over SSH** and returns their output. It exposes a single
`terminal` tool that an AI coding agent can use instead of its built-in local
terminal. Commands sent through this tool run on a separate machine — for
example a local VM — while the editor keeps running on your host.

It is written in Rust and talks SSH **natively** via [`russh`](https://crates.io/crates/russh)
(no `ssh` subprocess): `~/.ssh/config` is resolved by a built-in parser that
expands `Include` directives and tolerates the options OpenSSH accepts, and one
SSH connection is reused across commands, with each command opening its own
session channel.

The original motivation is to run [Zed](https://zed.dev)'s agent terminal calls
inside a VM: disable Zed's built-in `terminal` tool in a chosen agent profile
and enable this SSH tool there. File editing and language servers stay on the
host; other enabled tools may still operate outside the VM. A writable source
mount also lets VM commands modify files on the host.

It is intentionally generic: any SSH destination works (a Lima/Colima VM, a
container, a remote build box), and multi-repository workspaces are supported
through configurable path mappings.

## How it works

1. The agent calls this MCP server's `terminal` tool with a shell `command` and
   (ideally) an absolute `cd` path. Zed lists your workspace root directories
   in the agent's system prompt, so it knows the right path per repository.
2. The server translates the host directory to its location on the remote host
   using the configured `--path` mappings, then runs
   `cd <mapped-dir> && exec <shell> -lc '<command>'` over an SSH exec channel.
3. Combined stdout+stderr is returned with a one-line footer containing the
   exit code, host, and directory. The server retains at most
   `--output-limit` bytes (16 KB by default, at most 1 MiB) while the command
   runs. `head_lines`/`tail_lines` select the beginning and/or end within that
   same budget; omitted output is marked. Output is not streamed live, so keep
   commands bounded.

Because the same files are mounted at a predictable path on both sides, edits
made locally by Zed are immediately visible to commands run on the VM.

## Requirements

- A reachable SSH destination whose host key is already in `known_hosts` and
  that accepts **non-interactive** auth (key-based or SSH agent). Nothing
  prompts: passphrase-protected identity keys that cannot be loaded without a
  passphrase are skipped, and an untrusted host key fails the connection.
- The remote host must expose your source at a path derivable from the host
  path via a mapping (e.g. a shared mount). Identity mappings are supported
  when both sides use the same layout (`--allow-unmapped`).

## Install

### Homebrew (macOS & Linux)

```bash
brew tap dastrobu/tap
brew install ssh-terminal
```

### Installer Script (macOS & Linux)

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/dastrobu/ssh-terminal/releases/latest/download/ssh-terminal-installer.sh | sh
```

On Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/dastrobu/ssh-terminal/releases/latest/download/ssh-terminal-installer.ps1 | iex"
```

Pre-built binaries for macOS, Linux, and Windows are also attached to each
[GitHub Release](https://github.com/dastrobu/ssh-terminal/releases).

### Build from Source

Build from source (Rust 1.85+):

```bash
cargo build --release
# binary at target/release/ssh-terminal
```

## Quick start

Verify connectivity from the command line before wiring it into an editor —
`--command` runs a single command and prints the same rendered result the MCP
tool returns:

```bash
ssh-terminal --ssh dev.sbx --path "$HOME/code=$HOME/code" --command "uname -a"
ssh-terminal --ssh dev.sbx --path "$HOME/code=$HOME/code" --command "pwd && ls" --cd "$HOME/code/my-repo"
```

Note the `$HOME` on the right side of the mapping: it is kept verbatim and
expanded by the **remote** shell, not the local one.

## Configuration

All options are command-line flags; there is no environment-variable
configuration.

| Flag               | Default      | Description                                                                                              |
| ------------------ | ------------ | -------------------------------------------------------------------------------------------------------- |
| `--ssh`            | _(required)_ | SSH destination, e.g. `dev.sbx` or `user@host`, resolved through `~/.ssh/config`.                        |
| `--path`           | –            | `hostPrefix=remotePrefix` mapping, repeatable.                                                           |
| `--shell`          | `bash`       | Shell used on the remote host (`<shell> -lc <command>`).                                                 |
| `--transport`      | `stdio`      | `stdio` or `http`.                                                                                       |
| `--port`           | `8686`       | HTTP port (only used with `--transport=http`).                                                           |
| `--bind`           | `127.0.0.1`  | HTTP bind host: `localhost` or a loopback IP only.                                                       |
| `--host-info`      | –            | Free-form remote host description (OS, package manager, …) appended to the tool description.             |
| `--default-cwd`    | process cwd  | Host directory used when a call omits `cd`.                                                              |
| `--timeout`        | `120`        | Default command timeout in seconds.                                                                      |
| `--idle-reconnect` | `60`         | Reconnect instead of reusing the SSH connection when no command ran for this many seconds (`0` disables). |
| `--connect-retries` | `2`          | Retry attempts after the first when a command could not be delivered over SSH (`0` disables retrying). Rides out endpoints that are briefly unavailable, e.g. a VM that is still starting. |
| `--connect-retry-wait` | `1`      | Base wait between retry attempts in seconds; the wait doubles after each failure (`0` retries immediately). Retries share the command timeout. |
| `--output-limit`   | `16384`      | Maximum retained output bytes, including with `head_lines`/`tail_lines` (capped at 1 MiB).               |
| `--allow-unmapped` | `false`      | Use the host path verbatim on the remote when no mapping matches (identity mapping) instead of erroring. |
| `-v`, `--verbose`  | `info` logs  | Raise log verbosity on stderr: `-v` debug, `-vv` trace. `RUST_LOG` overrides. |

One-shot mode (implies it instead of starting the server): `--command`,
`--cd`, `--timeout-ms`, `--head-lines`, `--tail-lines`.

Logging goes to stderr (stdout carries the MCP protocol in stdio mode). `-v`
selects debug logs and `-vv` trace logs; `RUST_LOG` overrides both when set
(e.g. `RUST_LOG=ssh_terminal::sshconfig=debug` for resolver detail only). The
resolver logs each `Include` it expands and the config entry it resolves for
the host, which is the quickest way to diagnose an unreachable destination.

### Path mappings

A mapping `hostPrefix=remotePrefix` rewrites any host directory that lies under
`hostPrefix` to the corresponding location under `remotePrefix`:

- The **host prefix** is cleaned and made absolute; a leading `~/` is expanded
  to your home directory on the machine running the server. Matching is
  case-insensitive on Windows.
- The **remote prefix** is inserted verbatim into the remote shell command, so
  it may contain remote shell constructs such as `$HOME` or `~` that expand on
  the VM. This is important when the remote username differs from your local
  one (e.g. a macOS host user vs. a different guest user) — use `$HOME/...`
  and let the VM resolve it.
- When multiple mappings match, the **longest** (most specific) host prefix
  wins.
- If no mapping matches and `--allow-unmapped` is not set, the call fails with
  a clear error rather than running in an unexpected directory.

### Multi-repo workspaces

Add one mapping that covers the parent directory of all your repos (e.g.
`$HOME/code=$HOME/code`), or one mapping per repo if their remote locations
differ. The agent passes the absolute `cd` of the relevant repository with
each call, and the server routes it to the right place. No per-repo server
instances are needed.

## Zed configuration

Configure the SSH MCP connection under top-level `context_servers`, then create
a Zed Agent profile that disables the built-in `terminal` and enables this
server's `terminal` tool. The MCP tool's distinct name is
`mcp:ssh-terminal:terminal`. Merge this example with your existing Zed
settings:

```jsonc
{
  "context_servers": {
    "ssh-terminal": {
      "command": "ssh-terminal",
      "args": [
        "--ssh",
        "dev.sbx",
        "--path",
        "/Users/me/code=$HOME/code",
        "--host-info",
        "Ubuntu Linux VM (aarch64). Use apt, not brew.",
      ],
    },
  },
  "agent": {
    "profiles": {
      "vm-sandboxed": {
        "name": "VM Sandboxed",
        "tools": {
          "terminal": false,
        },
        "enable_all_context_servers": true,
        "context_servers": {
          "ssh-terminal": {
            "tools": {
              "terminal": true,
            },
          },
        },
      },
    },
  },
}
```

Note that Zed's `terminal_output_limit` setting only applies to the built-in
`terminal` tool. It has no effect on this server, whose output limit is
configured with the `--output-limit` flag instead (16 KB by default, matching
Zed's default; the configured value is reported in the tool description).

Select **VM Sandboxed** in the Agent Panel (or configure it via
**agent: Manage Profiles**). In Zed Agent threads using this profile, calls to
the SSH MCP `terminal` run in the VM instead of the built-in terminal on the
host. This is not a guarantee that every tool runs in the VM: file tools remain
on the host, other enabled tools or MCP servers may run commands elsewhere,
and other profiles, external agents, and terminal threads are not automatically
governed by this profile.

Agent profiles control **which tools are available**; `agent.tool_permissions`
separately controls whether an available tool needs approval. For example, to
ask before executing SSH terminal calls, add this rule under your existing
`agent` settings:

```jsonc
{
  "agent": {
    "tool_permissions": {
      "tools": {
        "mcp:ssh-terminal:terminal": { "default": "confirm" },
      },
    },
  },
}
```

For `--transport http`, point Zed at the endpoint URL instead of a command:
`http://127.0.0.1:8686/mcp`.

## SSH support

The server resolves destinations through `~/.ssh/config` using a built-in
resolver. It expands `Include` directives (recursively, with glob patterns,
`~`, and quoted paths), honors `Host` blocks (with glob patterns and negation)
and `Match` blocks, and applies global options (anything before the first
`Host`). Supported keywords: `Host`, `Match`, `Include`, `HostName`, `User`,
`Port`, `IdentityFile` (additive), `ProxyJump` (chains), `ProxyCommand`
(`none` disables a proxy configured by a later block, as in OpenSSH),
`UserKnownHostsFile`, `StrictHostKeyChecking`, `AddKeysToAgent`; unknown
keywords are ignored. An explicit `user@host` prefix on `--ssh` overrides the
configured user.

Authentication tries the configured `IdentityFile` keys first, then the SSH
agent (`SSH_AUTH_SOCK` on Unix, the OpenSSH named pipe on Windows), until one
succeeds. Host keys are verified against `known_hosts` (including hashed
entries and OpenSSH's `*`/`?` wildcard host patterns, such as the `*.sbx`
entry Docker Sandboxes records); an unknown or changed host key fails the
connection with a clear message.

Not supported (differences from the OpenSSH client):

- `Match` blocks are honored only for the `all`, `final`, and `host <pattern>`
  criteria; a block using other criteria (`user`, `originalhost`, `address`, …)
  is skipped rather than risk misapplying its options.
- A `ProxyJump` hop that itself declares `ProxyJump` has its jump list ignored
  (write the chain out explicitly: `--ssh` host config `ProxyJump a,b`).
- Passphrase-protected identity keys are skipped (nothing can prompt); rely on
  the SSH agent for those.
- Host certificate (`@cert.pub`) identities from the agent are offered, but
  `known_hosts` matching uses the underlying key.

## Security considerations

- **The VM is not a boundary for mounted source files.** SSH tool commands run
  on the remote host, but a writable mount lets them modify the host checkout.
  Zed's file-editing tools also continue to write on the host. Review other
  available tools and MCP servers before relying on this profile for isolation.
- Only key-based, non-interactive SSH is used. Provide keys via `IdentityFile`
  in `~/.ssh/config` or your SSH agent.
- The host key must already be trusted; first-connection prompts will fail.
  Lima seeds this for you; for other hosts, connect once manually or manage
  `known_hosts` out of band.
- HTTP mode has no authentication. It binds only to loopback (default
  `127.0.0.1`; `localhost` is accepted and mapped to IPv4 loopback). Any local
  process able to reach the endpoint can invoke commands on the configured SSH
  destination. Do not expose it on a nonlocal interface without authentication
  and access controls.

## Caveats and limitations

- **No long-running / background processes.** Execution is synchronous and
  bound by the timeout. Servers, watchers, and REPLs will be killed when the
  timeout elapses.
- The timeout is enforced locally by aborting the command; this does not
  guarantee the remote process is reaped. A cancelled command may leave an
  orphaned long-running process on the remote host. Keep commands bounded.
- stdout and stderr are **merged** into a single stream (no separate channels).
- No pseudo-terminal is allocated, so exit codes are reliable and output is
  not line-buffered through a tty, but fully interactive programs will not
  work.
- A non-zero remote exit code is reported as a normal tool result (the agent
  sees it); the one-shot CLI exits nonzero. Timeouts are tool errors. Exit code
  255 can mean either SSH failed or the remote command exited 255, so the
  result reports that ambiguity instead of assuming a connection failure.
- A remote command killed by a signal (OOM killer, segfault, `kill -9`) is a
  normal result too: the output so far is kept, the footer names the signal,
  and the exit code is 128 + the signal number, as in a shell.
- The remote host / VM must already be running; the server does not start it.
- One SSH connection is reused across commands and reconnected lazily when it
  dies. Commands are never executed twice: a reconnect-and-retry only happens
  when the failure occurred before the exec request could have been delivered.
  Connection failures are retried up to `--connect-retries` times with
  `--connect-retry-wait` backoff, which rides out endpoints that are briefly
  unavailable. An endpoint that reports its own unavailability as command
  output over a healthy session is indistinguishable from a failing command
  and is not retried.
- Some endpoints replace the host behind a connection that stays open, e.g. a
  sandbox proxy after the sandbox was recreated, a restored VM, or a load
  balancer failing over; commands on the old connection then fail although it
  looks healthy. To pick up the new host, the connection is replaced once no
  command has run on it for `--idle-reconnect` seconds (a connection with a
  running command is never replaced). A command issued within that window of
  such a swap still uses the old connection.

## License

MIT — see [LICENSE](LICENSE).
