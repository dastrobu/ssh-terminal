#!/usr/bin/env python3
"""Benchmark ssh-terminal (Rust, native SSH via russh) against ssh-terminal-mcp
(Go, ssh subprocess).

Both tools expose the same `terminal` MCP tool. This script measures how long
a trivial remote command takes through each implementation at three layers:

  1. raw         `ssh HOST CMD`             — the subprocess baseline the Go
                                              server pays per call
  2. one-shot    each tool's direct CLI mode — full per-invocation cost
  3. MCP server  JSON-RPC over stdio, N calls — the way editors use it; the
                 Rust server reuses one SSH connection, the Go server spawns
                 `ssh` per call

Usage:
  python3 scripts/bench.py --ssh dev.sbx
  python3 scripts/bench.py --ssh dev.sbx --runs 30 --warmup 5 --command 'uname -a'
  python3 scripts/bench.py --rust target/release/ssh-terminal --go ~/bin/ssh-terminal-mcp
  python3 scripts/bench.py --ssh dev.sbx --skip-mcp   # only the cheap phases

Both tools default the remote working directory to the process working
directory, which must be mapped or allowed verbatim. To keep the benchmark
config-free, everything is started in / with identity (unmapped) cwd: / is
the only directory guaranteed to exist on both sides - macOS canonicalizes
/tmp to /private/tmp, which typical Linux remotes do not have - so commands
run in / on the remote host.

Requirements: python3 (stdlib only) and the tool binaries. Binaries are
auto-detected (PATH, then target/{release,debug} for the Rust tool); override
with --rust / --go. The Go phases are skipped with a warning if that binary
is not available.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import select
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Working directory used to start the tools. Both tools default the remote
# working directory to the process cwd; / is the only directory guaranteed to
# exist on both sides (macOS canonicalizes /tmp to /private/tmp, which typical
# Linux remotes do not have), and with identity (unmapped) cwd the tools run
# there without any --path configuration.
BENCH_CWD = "/"

# Protocol versions to try, newest first; servers that do not understand one
# of them answer with a JSON-RPC error and we fall back to the next.
PROTO_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"]


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def ms(seconds: float) -> str:
    return f"{seconds * 1000:.1f}"


def percentile(sorted_samples: list[float], frac: float) -> float:
    """Nearest-rank percentile of an ascending sample list."""
    index = max(0, math.ceil(frac * len(sorted_samples)) - 1)
    return sorted_samples[index]


def summarize(samples: list[float]) -> dict:
    ordered = sorted(samples)
    return {
        "min": ordered[0],
        "median": statistics.median(ordered),
        "mean": statistics.fmean(ordered),
        "p95": percentile(ordered, 0.95),
        "max": ordered[-1],
    }


def go_env() -> dict:
    """Environment without SSH_TERMINAL_MCP_* so stray settings cannot leak in."""
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("SSH_TERMINAL_MCP_")
    }


def run_timed(argv: list[str], env: dict | None = None, timeout: float = 120.0,
              cwd: str | None = None):
    """Run argv once; return (elapsed, returncode, stdout_tail, stderr_tail)."""
    start = time.perf_counter()
    proc = subprocess.run(argv, capture_output=True, timeout=timeout, env=env, cwd=cwd)
    elapsed = time.perf_counter() - start
    stdout = proc.stdout.decode(errors="replace")
    stderr = proc.stderr.decode(errors="replace")
    return elapsed, proc.returncode, stdout[-400:], stderr[-400:]


# ---------------------------------------------------------------------------
# minimal MCP client (JSON-RPC 2.0 over the server's stdio)
# ---------------------------------------------------------------------------


class McpError(RuntimeError):
    pass


class McpServer:
    def __init__(self, argv: list[str], cwd: str = BENCH_CWD):
        self._stderr = tempfile.TemporaryFile(prefix="ssh-terminal-bench-")
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
            cwd=cwd,
        )
        self._id = 0

    def _send(self, message: dict) -> None:
        self._proc.stdin.write((json.dumps(message) + "\n").encode())
        self._proc.stdin.flush()

    def _recv(self, request_id: int, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        buffer = b""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError(f"timed out waiting for response id={request_id}")
            ready, _, _ = select.select([self._proc.stdout], [], [], remaining)
            if not ready:
                continue
            chunk = self._proc.stdout.read1(65536)
            if not chunk:
                raise McpError("server closed stdout")
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line.strip():
                    continue
                message = json.loads(line)
                if message.get("id") == request_id:
                    return message

    def initialize(self, timeout: float) -> str:
        last_error = None
        for version in PROTO_VERSIONS:
            self._id += 1
            request_id = self._id
            self._send(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": version,
                        "capabilities": {},
                        "clientInfo": {"name": "ssh-terminal-bench", "version": "0.1.0"},
                    },
                }
            )
            response = self._recv(request_id, timeout)
            if "error" in response:
                last_error = response["error"]
                continue
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            return response["result"].get("protocolVersion", version)
        raise McpError(f"initialize failed for all protocol versions: {last_error}")

    def call_tool(self, name: str, arguments: dict, timeout: float) -> tuple[float, str]:
        """Call the tool; return (elapsed, rendered result text)."""
        self._id += 1
        request_id = self._id
        start = time.perf_counter()
        self._send(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        response = self._recv(request_id, timeout)
        elapsed = time.perf_counter() - start
        if "error" in response:
            raise McpError(f"tools/call failed: {response['error']}")
        result = response.get("result") or {}
        text = next(
            (
                block.get("text", "")
                for block in result.get("content", [])
                if block.get("type") == "text"
            ),
            "",
        )
        # The tools report command/SSH failures as tool-level errors inside a
        # successful JSON-RPC result (MCP spells the flag `isError`); such a
        # call did not measure what it was supposed to, so treat it as a
        # phase error.
        if result.get("isError", result.get("is_error")):
            raise McpError(f"tool reported an error: {text or result}")
        return elapsed, text

    def stderr_tail(self) -> str:
        self._stderr.seek(0)
        return self._stderr.read().decode(errors="replace")[-400:]

    def close(self) -> None:
        try:
            self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)
        self._stderr.close()


# ---------------------------------------------------------------------------
# benchmark phases
# ---------------------------------------------------------------------------


@dataclass
class Phase:
    key: str
    label: str
    cold: float | None = None  # first MCP call (includes lazy SSH setup)
    startup: float | None = None  # server spawn + initialize round trip
    samples: list[float] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def check_remote_exit(text: str) -> None:
    """Raise if the rendered result reports a non-zero remote exit code.

    The tools treat a non-zero exit as a normal result (the tool-level error
    flag stays unset), so a command that fails on the remote - e.g. because
    a cd failed - would otherwise be timed as if it had succeeded.
    """
    match = re.search(r"\[exit code (\d+)\b", text)
    if match and match.group(1) != "0":
        raise McpError(f"remote command exited with code {match.group(1)}")


def bench_process(argv: list[str], runs: int, warmup: int, env: dict | None):
    """Time `runs` sequential invocations of a process, discarding `warmup`."""
    samples: list[float] = []
    errors: list[str] = []
    for _ in range(warmup + runs):
        try:
            elapsed, code, stdout, stderr = run_timed(argv, env=env, cwd=BENCH_CWD)
        except subprocess.TimeoutExpired:
            errors.append("invocation timed out")
            continue
        except OSError as error:
            errors.append(str(error))
            break
        if code != 0:
            # Prefer stdout: for the one-shot modes the rendered result (with
            # the remote output) is the actually useful diagnostic.
            detail = stdout.strip() or stderr.strip()
            errors.append(f"exit {code}: {detail}")
            continue
        samples.append(elapsed)
    return samples, errors


def bench_mcp(argv: list[str], command: str, runs: int, warmup: int,
              call_timeout: float, env: dict | None) -> Phase:
    """Start an MCP server, initialize it, then time individual tool calls."""
    phase = Phase(key="", label="")  # key/label filled in by the caller
    server = McpServer(argv)
    try:
        start = time.perf_counter()
        server.initialize(call_timeout)
        phase.startup = time.perf_counter() - start
        arguments = {"command": command}
        phase.cold, cold_text = server.call_tool("terminal", arguments, call_timeout)
        check_remote_exit(cold_text)
        for _ in range(warmup):
            _, text = server.call_tool("terminal", arguments, call_timeout)
            check_remote_exit(text)
        for _ in range(runs):
            elapsed, text = server.call_tool("terminal", arguments, call_timeout)
            check_remote_exit(text)
            phase.samples.append(elapsed)
    except (McpError, OSError, subprocess.TimeoutExpired) as error:
        tail = server.stderr_tail()
        phase.errors.append(f"{error}\n--- server stderr (tail) ---\n{tail}")
    finally:
        server.close()
    return phase


# ---------------------------------------------------------------------------
# binary discovery
# ---------------------------------------------------------------------------


def find_rust(explicit: str | None) -> Path | None:
    if explicit:
        path = Path(explicit).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return path
        sys.exit(f"error: --rust {explicit} is not an executable file")
    found = shutil.which("ssh-terminal")
    if found:
        return Path(found)
    for candidate in (
        REPO / "target" / "release" / "ssh-terminal",
        REPO / "target" / "debug" / "ssh-terminal",
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def find_go(explicit: str | None) -> Path | None:
    if explicit:
        path = Path(explicit).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return path
        sys.exit(f"error: --go {explicit} is not an executable file")
    found = shutil.which("ssh-terminal-mcp")
    return Path(found) if found else None


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------


def get_phase(phases: list[Phase], key: str) -> Phase | None:
    return next((phase for phase in phases if phase.key == key), None)


def print_report(phases: list[Phase], warnings: list[str], rust_bin, go_bin, args) -> None:
    print("ssh-terminal benchmark")
    print(f"  host:    {args.ssh}")
    print(f"  command: {args.command!r}")
    print(f"  runs:    {args.runs} measured per phase ({args.warmup} warmup discarded)")
    print(f"  remote cwd: {BENCH_CWD} (identity mapping)")
    print(f"  rust:    {rust_bin or 'not found'}")
    print(f"  go:      {go_bin or 'not found'}")
    print()
    for warning in warnings:
        print(f"warning: {warning}")
    if warnings:
        print()

    if not phases:
        print("nothing to benchmark — check the warnings above")
        return

    header = (
        f"{'phase':<40} {'cold':>8} {'min':>8} {'median':>8}"
        f" {'mean':>8} {'p95':>8} {'max':>8}   (ms)"
    )
    print(header)
    print("-" * len(header))
    for phase in phases:
        if not phase.samples:
            detail = phase.errors[0].splitlines()[0] if phase.errors else "no samples"
            print(f"{phase.label:<40}  (failed: {detail})")
            continue
        stats = summarize(phase.samples)
        cold = ms(phase.cold) if phase.cold is not None else "—"
        row = (
            f"{phase.label:<40} {cold:>8} {ms(stats['min']):>8}"
            f" {ms(stats['median']):>8} {ms(stats['mean']):>8}"
            f" {ms(stats['p95']):>8} {ms(stats['max']):>8}"
        )
        print(row)
        if phase.startup is not None:
            print(f"{'':<4}server startup + initialize: {ms(phase.startup)} ms")

    failures = [(phase.label, phase.errors) for phase in phases if phase.errors]
    if failures:
        print()
        for label, errors in failures:
            print(f"--- {label} errors ---")
            for error in errors[:3]:
                print(error)

    print()
    print_verdict(phases)


def print_verdict(phases: list[Phase]) -> None:
    lines: list[str] = []

    go_mcp = get_phase(phases, "go-mcp")
    rust_mcp = get_phase(phases, "rust-mcp")
    if go_mcp and go_mcp.samples and rust_mcp and rust_mcp.samples:
        go_median = statistics.median(go_mcp.samples)
        rust_median = statistics.median(rust_mcp.samples)
        speedup = go_median / rust_median
        lines.append(
            f"MCP per call (warm): go {ms(go_median)} ms  vs  "
            f"rust {ms(rust_median)} ms  ->  rust is {speedup:.1f}x faster"
        )
        if speedup >= 2.0:
            lines.append(
                "Verdict: connection reuse is a large win; keep the native SSH implementation."
            )
        elif speedup >= 1.2:
            lines.append("Verdict: native SSH with connection reuse is measurably faster.")
        else:
            lines.append(
                "Verdict: the difference is small - SSH transport overhead is negligible"
            )
            lines.append(
                "         either way; the simpler ssh-subprocess approach is acceptable."
            )

    ssh_base = get_phase(phases, "ssh")
    rust_one = get_phase(phases, "rust-oneshot")
    if ssh_base and ssh_base.samples and rust_one and rust_one.samples:
        base = statistics.median(ssh_base.samples)
        native = statistics.median(rust_one.samples)
        ratio = native / base
        lines.append(
            f"Cold one-shot:       ssh {ms(base)} ms  vs  rust {ms(native)} ms"
            f"  ({ratio:.2f}x)"
        )
        if ratio >= 0.9:
            lines.append(
                "A cold native connection costs about the same as an ssh subprocess:"
            )
            lines.append(
                "per-connection SSH cost dominates; the win comes from reusing the"
            )
            lines.append("connection, not from russh being faster to set up.")

    go_one = get_phase(phases, "go-oneshot")
    if go_one and go_one.samples and ssh_base and ssh_base.samples:
        overhead = statistics.median(go_one.samples) - statistics.median(ssh_base.samples)
        lines.append(
            f"Go tooling overhead on top of raw ssh: ~{ms(overhead)} ms per invocation"
        )

    if lines:
        print("Findings:")
        for line in lines:
            print(f"  {line}")


# ---------------------------------------------------------------------------
# phase construction
# ---------------------------------------------------------------------------


def build_phases(args, rust_bin, go_bin, ssh_bin, env) -> list[Phase]:
    phases: list[Phase] = []

    if not args.skip_raw:
        if ssh_bin:
            samples, errors = bench_process(
                [ssh_bin, args.ssh, args.command], args.runs, args.warmup, env
            )
            phases.append(
                Phase(key="ssh", label="ssh baseline (subprocess)", samples=samples, errors=errors)
            )
        if go_bin:
            samples, errors = bench_process(
                [
                    str(go_bin),
                    "tool",
                    "terminal",
                    "--ssh-host",
                    args.ssh,
                    "--command",
                    args.command,
                    "--allow-unmapped-cwd",
                ],
                args.runs,
                args.warmup,
                env,
            )
            phases.append(
                Phase(
                    key="go-oneshot",
                    label="go one-shot (tool terminal)",
                    samples=samples,
                    errors=errors,
                )
            )
        if rust_bin:
            samples, errors = bench_process(
                [
                    str(rust_bin),
                    "--ssh",
                    args.ssh,
                    "--command",
                    args.command,
                    "--allow-unmapped",
                ],
                args.runs,
                args.warmup,
                None,
            )
            phases.append(
                Phase(
                    key="rust-oneshot",
                    label="rust one-shot (--command)",
                    samples=samples,
                    errors=errors,
                )
            )

    if not args.skip_mcp:
        if go_bin:
            phase = bench_mcp(
                [
                    str(go_bin),
                    "run",
                    "--transport",
                    "stdio",
                    "--ssh-host",
                    args.ssh,
                    "--allow-unmapped-cwd",
                ],
                args.command,
                args.runs,
                args.warmup,
                args.call_timeout,
                env,
            )
            phase.key, phase.label = "go-mcp", "go MCP server (ssh per call)"
            phases.append(phase)
        if rust_bin:
            phase = bench_mcp(
                [
                    str(rust_bin),
                    "--transport",
                    "stdio",
                    "--ssh",
                    args.ssh,
                    "--allow-unmapped",
                ],
                args.command,
                args.runs,
                args.warmup,
                args.call_timeout,
                env,
            )
            phase.key, phase.label = "rust-mcp", "rust MCP server (reused connection)"
            phases.append(phase)

    return phases


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark the Rust ssh-terminal against the Go ssh-terminal-mcp."
    )
    parser.add_argument("--ssh", default="dev.sbx", help="SSH destination (default: dev.sbx)")
    parser.add_argument("--runs", type=int, default=15, help="measured runs per phase")
    parser.add_argument("--warmup", type=int, default=2, help="warmup runs discarded per phase")
    parser.add_argument("--command", default="true", help="remote command to time")
    parser.add_argument("--rust", help="path to the Rust ssh-terminal binary")
    parser.add_argument("--go", help="path to the Go ssh-terminal-mcp binary")
    parser.add_argument(
        "--call-timeout",
        type=float,
        default=60.0,
        help="per-call timeout in seconds (MCP phases)",
    )
    parser.add_argument("--skip-raw", action="store_true", help="skip the raw/one-shot phases")
    parser.add_argument("--skip-mcp", action="store_true", help="skip the MCP server phases")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be >= 1")
    if args.warmup < 0:
        parser.error("--warmup must be >= 0")
    return args


def main() -> None:
    args = parse_args()
    rust_bin = find_rust(args.rust)
    go_bin = find_go(args.go)
    ssh_bin = shutil.which("ssh")

    warnings: list[str] = []
    if rust_bin is None:
        warnings.append(
            "rust binary not found (looked on PATH and in target/{release,debug}); "
            "Rust phases skipped - pass --rust PATH"
        )
    if go_bin is None:
        warnings.append("go binary not found on PATH; Go phases skipped - pass --go PATH")
    if ssh_bin is None:
        warnings.append("ssh client not found on PATH; raw baseline skipped")
    if args.skip_raw and args.skip_mcp:
        sys.exit("error: both --skip-raw and --skip-mcp given; nothing to do")

    phases = build_phases(args, rust_bin, go_bin, ssh_bin, go_env())
    print_report(phases, warnings, rust_bin, go_bin, args)


if __name__ == "__main__":
    main()