//! A resilient OpenSSH `ssh_config` resolver.
//!
//! The `russh-config` crate's parser is all-or-nothing: it rejects configs
//! that OpenSSH accepts — for example an `Include` directive, or any option
//! appearing before the first `Host` block — and reports that as the
//! misleading `HostNotFound` ("Host not found"). This module resolves
//! `~/.ssh/config` the way OpenSSH does, for the options this tool needs:
//!
//! - recursive `Include` expansion (globs, `~`, quoted paths, depth-capped),
//! - `Host` blocks with glob patterns and `!` negation,
//! - `Match` blocks (`all`, `final`, and `host <pattern>`; other criteria are
//!   skipped rather than misapplied),
//! - global options (anything before the first `Host`/`Match`), which apply to
//!   every host,
//! - first-obtained-value-wins for most keywords, with `IdentityFile`
//!   additive (all matching identity files are kept, in order),
//! - unknown keywords skipped instead of aborting the whole file.
//!
//! The result is a [`russh_config::Config`], so the rest of the connection
//! code (host/port/user resolution, `ProxyCommand`/TCP streams) is unchanged.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use russh_config::{AddKeysToAgent, Config, HostConfig};

use crate::pathmap;

/// OpenSSH recurses into `Include` files. Cap the depth so a config that
/// includes itself (directly or transitively) fails fast with a clear
/// message instead of exhausting the stack.
const MAX_INCLUDE_DEPTH: usize = 16;

/// Resolve the `ssh_config` entry for `host` from `~/.ssh/config`.
///
/// Returns default settings when there is no config file (a normal situation:
/// many hosts are reachable without one). Genuine problems — an unreadable
/// config, an `Include` loop that exceeds the depth cap — are reported.
pub fn resolve(host: &str) -> Result<Config> {
    let home = pathmap::home_dir().context("cannot determine the home directory")?;
    let config_path = home.join(".ssh").join("config");
    tracing::debug!(
        "resolving ssh_config for {host:?} from {}",
        config_path.display()
    );
    resolve_path(&config_path, host)
}

/// Resolve `host` against the config file at `config_path`.
///
/// Split out from [`resolve`] so tests can point it at a temporary config
/// without touching the process's real `$HOME`.
pub fn resolve_path(config_path: &Path, host: &str) -> Result<Config> {
    let contents = match std::fs::read_to_string(config_path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // No config file: defaults are the correct behaviour.
            tracing::debug!("no SSH config at {}; using defaults", config_path.display());
            return Ok(Config::default(host));
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("cannot read SSH config {}", config_path.display()));
        }
    };

    let base_dir = config_path.parent();
    let contents = expand_includes(&contents, base_dir, 0)?;
    let blocks = parse_blocks(&contents);
    let host_config = resolve_host(&blocks, host);

    Ok(Config {
        host_name: host.to_string(),
        // `Config::user()`/`port()`/`host()` fall back to `host_config`, then
        // to sensible defaults, so leaving these None matches russh-config.
        user: None,
        port: None,
        host_config,
    })
}

// ---------------------------------------------------------------------------
// Include expansion
// ---------------------------------------------------------------------------

/// Read `contents`, replacing every `Include` directive with the contents of
/// the files it matches (recursively). `base_dir` is the directory of the
/// file the contents came from, used to resolve relative include patterns.
fn expand_includes(contents: &str, base_dir: Option<&Path>, depth: usize) -> Result<String> {
    if depth > MAX_INCLUDE_DEPTH {
        bail!("`Include` recursion exceeded {MAX_INCLUDE_DEPTH} levels");
    }

    let mut output = String::new();
    for line in contents.lines() {
        match include_pattern(line.trim()) {
            Some(pattern) => {
                for path in expand_include_pattern(&pattern, base_dir)? {
                    let included = std::fs::read_to_string(&path)
                        .with_context(|| format!("cannot read included file {}", path.display()))?;
                    output.push_str(&expand_includes(&included, path.parent(), depth + 1)?);
                    output.push('\n');
                }
            }
            None => {
                output.push_str(line);
                output.push('\n');
            }
        }
    }
    Ok(output)
}

/// If `line` is an `Include` directive, return its unquoted pattern.
fn include_pattern(line: &str) -> Option<String> {
    let mut tokens = line.splitn(2, char::is_whitespace);
    let keyword = tokens.next()?;
    if !keyword.eq_ignore_ascii_case("include") {
        return None;
    }
    let value = tokens.next()?.trim();
    Some(strip_quotes(value).to_string())
}

/// Expand an `Include` pattern to the list of files it matches. `~` is
/// expanded; relative patterns resolve against `base_dir`; glob characters
/// (`*`, `?`) are matched against the filesystem. A pattern that matches
/// nothing yields an empty list (not an error).
fn expand_include_pattern(pattern: &str, base_dir: Option<&Path>) -> Result<Vec<PathBuf>> {
    let expanded = expand_tilde(pattern);
    let anchored = match base_dir {
        Some(base) if !expanded.is_absolute() => base.join(expanded),
        _ => expanded,
    };
    let pattern_str = anchored.to_string_lossy().into_owned();

    let mut paths = Vec::new();
    let entries = glob::glob(&pattern_str)
        .with_context(|| format!("invalid `Include` pattern {pattern:?}"))?;
    for entry in entries {
        paths.push(entry.context("failed to read `Include` glob")?);
    }
    tracing::debug!("`Include {pattern:?}` matched {} file(s)", paths.len());
    for path in &paths {
        tracing::debug!("  included {}", path.display());
    }
    Ok(paths)
}

// ---------------------------------------------------------------------------
// Block parsing
// ---------------------------------------------------------------------------

/// A parsed config section: a set of applicability rules plus the keywords
/// found within it.
struct Block {
    applicability: Applicability,
    config: HostConfig,
}

/// When a [`Block`] applies while resolving a host.
enum Applicability {
    /// Global options, or `Match all`/`Match final`: always applies.
    Always,
    /// A `Host` (or `Match host`) block: applies when the host matches.
    Patterns(Vec<HostPattern>),
    /// A `Match` block whose criteria this resolver does not evaluate; the
    /// block is ignored rather than risk misapplying its options.
    Never,
}

/// One glob pattern from a `Host` line, with optional `!` negation.
struct HostPattern {
    pattern: String,
    negated: bool,
}

/// Parse fully include-expanded `contents` into ordered [`Block`]s.
fn parse_blocks(contents: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    // The block currently being filled. `None` until the first keyword, at
    // which point global options start an `Always` block.
    let mut current: Option<Block> = None;

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = trimmed.splitn(2, char::is_whitespace);
        let keyword = tokens.next().unwrap_or("");
        let value = tokens.next().unwrap_or("").trim();

        let applicability = match keyword.to_ascii_lowercase().as_str() {
            "host" => Some(Applicability::Patterns(parse_host_patterns(value))),
            "match" => Some(parse_match_applicability(value)),
            _ => None,
        };

        match applicability {
            Some(applicability) => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                current = Some(Block {
                    applicability,
                    config: HostConfig::default(),
                });
            }
            None => {
                // A keyword: attach it to the current block, or start a global
                // one for options that appear before any `Host`/`Match`.
                let block = current.get_or_insert_with(|| Block {
                    applicability: Applicability::Always,
                    config: HostConfig::default(),
                });
                apply_keyword(&mut block.config, keyword, value);
            }
        }
    }

    if let Some(block) = current {
        blocks.push(block);
    }
    blocks
}

/// Parse the patterns of a `Host` line, honouring `!` negation.
fn parse_host_patterns(value: &str) -> Vec<HostPattern> {
    value
        .split_ascii_whitespace()
        .map(|token| {
            let (negated, pattern) = match token.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, token),
            };
            HostPattern {
                pattern: pattern.to_string(),
                negated,
            }
        })
        .collect()
}

/// Decide when a `Match` block applies. Only the criteria this resolver can
/// evaluate safely are honoured; anything else is skipped.
fn parse_match_applicability(value: &str) -> Applicability {
    let mut tokens = value.splitn(2, char::is_whitespace);
    let criterion = tokens.next().unwrap_or("").to_ascii_lowercase();
    let argument = tokens.next().unwrap_or("").trim();
    match criterion.as_str() {
        "all" | "final" => Applicability::Always,
        // `host` and `originalhost` take a comma-separated pattern list, the
        // same `match_pattern_list` syntax `Host` uses. In this resolver both
        // are matched against the destination as typed (the alias), which is
        // what `originalhost` means and a safe reading of `host`.
        "host" | "originalhost" => {
            let patterns = parse_pattern_list(argument);
            if patterns.is_empty() {
                Applicability::Never
            } else {
                Applicability::Patterns(patterns)
            }
        }
        // `user`, `localuser`, `address`, ... — criteria we do not evaluate.
        _ => Applicability::Never,
    }
}

/// Parse a comma-separated OpenSSH pattern list (`*.sbx,!*'*`), stripping a
/// matching pair of surrounding quotes and honouring `!` negation.
fn parse_pattern_list(value: &str) -> Vec<HostPattern> {
    strip_quotes(value.trim())
        .split(',')
        .filter_map(|token| {
            let token = token.trim();
            if token.is_empty() {
                return None;
            }
            let (negated, pattern) = match token.strip_prefix('!') {
                Some(rest) => (true, rest),
                None => (false, token),
            };
            Some(HostPattern {
                pattern: pattern.to_string(),
                negated,
            })
        })
        .collect()
}

/// Apply a single keyword to a block's config. Unknown keywords are ignored,
/// mirroring OpenSSH's tolerance of options it does not recognise.
fn apply_keyword(config: &mut HostConfig, keyword: &str, value: &str) {
    match keyword.to_ascii_lowercase().as_str() {
        "hostname" => config.hostname = some(value),
        "user" => config.user = some(value),
        "port" => config.port = value.parse::<u16>().ok(),
        "identityfile" => {
            config
                .identity_file
                .get_or_insert_with(Vec::new)
                .push(expand_tilde_path(value));
        }
        "proxyjump" => config.proxy_jump = some(value),
        "proxycommand" => config.proxy_command = some(value),
        "userknownhostsfile" => config.user_known_hosts_file = Some(expand_tilde_path(value)),
        "stricthostkeychecking" => {
            config.strict_host_key_checking =
                Some(!value.eq_ignore_ascii_case("no") && !value.is_empty());
        }
        "addkeystoagent" => {
            config.add_keys_to_agent = Some(match value.to_ascii_lowercase().as_str() {
                "yes" => AddKeysToAgent::Yes,
                "confirm" => AddKeysToAgent::Confirm,
                "ask" => AddKeysToAgent::Ask,
                _ => AddKeysToAgent::No,
            });
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Host resolution
// ---------------------------------------------------------------------------

/// Merge every applicable block into a single [`HostConfig`], first
/// obtained value winning except for `IdentityFile`, which is additive.
fn resolve_host(blocks: &[Block], host: &str) -> HostConfig {
    let mut resolved = HostConfig::default();
    let mut matched = 0;
    for block in blocks {
        let applies = match &block.applicability {
            Applicability::Always => true,
            Applicability::Patterns(patterns) => host_matches(host, patterns),
            Applicability::Never => false,
        };
        if applies {
            matched += 1;
            merge_into(&mut resolved, &block.config);
        }
    }
    tracing::debug!(
        matched_blocks = matched,
        ?resolved,
        "ssh_config resolution for host {host:?}"
    );
    resolved
}

/// A block applies when any positive pattern matches and no negated pattern
/// matches (OpenSSH: "if a negated entry is matched, the Host entry is
/// ignored").
fn host_matches(host: &str, patterns: &[HostPattern]) -> bool {
    let mut matched = false;
    for pattern in patterns {
        if glob_match(host, &pattern.pattern) {
            if pattern.negated {
                return false;
            }
            matched = true;
        }
    }
    matched
}

/// Case-sensitive glob match, as OpenSSH uses for `Host` patterns.
fn glob_match(host: &str, pattern: &str) -> bool {
    glob::Pattern::new(pattern).is_ok_and(|pattern| pattern.matches(host))
}

/// Fold one block's keywords into the accumulating config.
fn merge_into(resolved: &mut HostConfig, source: &HostConfig) {
    if resolved.hostname.is_none() {
        resolved.hostname = source.hostname.clone();
    }
    if resolved.user.is_none() {
        resolved.user = source.user.clone();
    }
    if resolved.port.is_none() {
        resolved.port = source.port;
    }
    // IdentityFile is additive: every matching block contributes its files,
    // in order, so all of them can be tried.
    if let Some(files) = &source.identity_file {
        resolved
            .identity_file
            .get_or_insert_with(Vec::new)
            .extend(files.iter().cloned());
    }
    if resolved.proxy_command.is_none() {
        resolved.proxy_command = source.proxy_command.clone();
    }
    if resolved.proxy_jump.is_none() {
        resolved.proxy_jump = source.proxy_jump.clone();
    }
    if resolved.add_keys_to_agent.is_none() {
        resolved.add_keys_to_agent = source.add_keys_to_agent;
    }
    if resolved.user_known_hosts_file.is_none() {
        resolved.user_known_hosts_file = source.user_known_hosts_file.clone();
    }
    if resolved.strict_host_key_checking.is_none() {
        resolved.strict_host_key_checking = source.strict_host_key_checking;
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// `Some(value)` unless `value` is empty.
fn some(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Strip a matching pair of surrounding single or double quotes.
fn strip_quotes(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('\'') && value.ends_with('\''))
            || (value.starts_with('"') && value.ends_with('"')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

/// Expand a leading `~` / `~/` to the home directory, leaving other paths
/// untouched. Quotes are stripped first.
fn expand_tilde_path(value: &str) -> PathBuf {
    expand_tilde(strip_quotes(value.trim()))
}

fn expand_tilde(value: &str) -> PathBuf {
    if value == "~" {
        return pathmap::home_dir().unwrap_or_else(|| PathBuf::from("~"));
    }
    if let Some(rest) = value.strip_prefix("~/")
        && let Some(home) = pathmap::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary config directory, removed when the guard is dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "ssh-terminal-sshconfig-{label}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&path, contents).expect("write temp file");
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn resolve_str(dir: &TempDir, config: &str, host: &str) -> HostConfig {
        let path = dir.write("config", config);
        resolve_path(&path, host).expect("resolve").host_config
    }

    #[test]
    fn resolves_a_simple_host_block() {
        let dir = TempDir::new("simple");
        let config = resolve_str(
            &dir,
            "Host dev\n  HostName 10.0.0.5\n  User alice\n  Port 2222\n",
            "dev",
        );
        assert_eq!(config.hostname.as_deref(), Some("10.0.0.5"));
        assert_eq!(config.user.as_deref(), Some("alice"));
        assert_eq!(config.port, Some(2222));
    }

    #[test]
    fn unknown_host_gets_empty_config() {
        let dir = TempDir::new("unknown");
        let config = resolve_str(&dir, "Host dev\n  HostName 10.0.0.5\n", "other");
        assert!(config.hostname.is_none());
        assert!(config.user.is_none());
    }

    #[test]
    fn missing_config_file_yields_defaults() {
        let dir = TempDir::new("missing");
        let path = dir.0.join("nope");
        let config = resolve_path(&path, "dev").expect("resolve");
        assert_eq!(config.host_name, "dev");
        assert!(config.host_config.hostname.is_none());
    }

    #[test]
    fn global_options_apply_to_every_host() {
        let dir = TempDir::new("global");
        let config = resolve_str(
            &dir,
            "IdentityFile ~/.ssh/id_ed25519\nServerAliveInterval 30\n\nHost dev\n  HostName 10.0.0.5\n",
            "dev",
        );
        assert_eq!(config.hostname.as_deref(), Some("10.0.0.5"));
        // The global IdentityFile is picked up even though it precedes Host.
        assert_eq!(config.identity_file.map(|f| f.len()), Some(1));
    }

    #[test]
    fn include_is_expanded() {
        let dir = TempDir::new("include");
        dir.write(
            "included/config",
            "Host dev\n  HostName 10.0.0.5\n  User alice\n",
        );
        let config = resolve_str(&dir, "Include included/config\n", "dev");
        assert_eq!(config.hostname.as_deref(), Some("10.0.0.5"));
        assert_eq!(config.user.as_deref(), Some("alice"));
    }

    #[test]
    fn include_glob_expands_to_multiple_files() {
        let dir = TempDir::new("glob");
        dir.write("d/a", "Host alpha\n  HostName 1.1.1.1\n");
        dir.write("d/b", "Host beta\n  HostName 2.2.2.2\n");
        dir.write("config", "Include d/*\n");
        assert_eq!(
            resolve_str(&dir, "Include d/*\n", "alpha")
                .hostname
                .as_deref(),
            Some("1.1.1.1")
        );
        assert_eq!(
            resolve_str(&dir, "Include d/*\n", "beta")
                .hostname
                .as_deref(),
            Some("2.2.2.2")
        );
    }

    #[test]
    fn quoted_include_path_with_spaces() {
        let dir = TempDir::new("quoted");
        dir.write(
            "Application Support/sub/config",
            "Host dev\n  HostName 10.0.0.5\n",
        );
        let config = resolve_str(&dir, "Include \"Application Support/sub/config\"\n", "dev");
        assert_eq!(config.hostname.as_deref(), Some("10.0.0.5"));
    }

    #[test]
    fn first_value_wins_but_identity_files_are_additive() {
        let dir = TempDir::new("merge");
        // Global default user, overridden per-host for User but IdentityFile
        // accumulates from both blocks.
        let config = resolve_str(
            &dir,
            "User global\nIdentityFile /g\n\nHost dev\n  User local\n  IdentityFile /h\n  HostName 10.0.0.5\n",
            "dev",
        );
        // First-obtained value wins for User (global came first).
        assert_eq!(config.user.as_deref(), Some("global"));
        // IdentityFile is additive, in order.
        let files: Vec<String> = config
            .identity_file
            .unwrap_or_default()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        assert_eq!(files, vec!["/g", "/h"]);
    }

    #[test]
    fn host_glob_and_negation() {
        let dir = TempDir::new("patterns");
        dir.write(
            "config",
            "Host *.example.com !secret.example.com\n  User bob\n  HostName 10.0.0.5\n",
        );
        assert_eq!(
            resolve_str(
                &dir,
                "Host *.example.com !secret.example.com\n  User bob\n  HostName 10.0.0.5\n",
                "web.example.com"
            )
            .user
            .as_deref(),
            Some("bob")
        );
        // Negated pattern: the block is ignored for this host.
        assert!(
            resolve_str(
                &dir,
                "Host *.example.com !secret.example.com\n  User bob\n  HostName 10.0.0.5\n",
                "secret.example.com"
            )
            .user
            .is_none()
        );
    }

    #[test]
    fn match_all_applies_tracked_keywords() {
        let dir = TempDir::new("match");
        // `Match all` contributes a keyword we track; it must not displace the
        // more specific `Host` block's values, and must not break resolution.
        let config = resolve_str(
            &dir,
            "Host dev\n  HostName 10.0.0.5\n\nMatch all\n  Port 2222\n  User matchuser\n",
            "dev",
        );
        assert_eq!(config.hostname.as_deref(), Some("10.0.0.5"));
        // The Host block did not set Port/User, so Match all's values apply.
        assert_eq!(config.port, Some(2222));
        assert_eq!(config.user.as_deref(), Some("matchuser"));
    }

    #[test]
    fn match_originalhost_pattern_list() {
        let dir = TempDir::new("orighost");
        // The Docker Sandboxes shape: a quoted, comma-separated pattern list
        // with `!` negation. `dev.sbx` matches `*.sbx` and has no quote, so
        // the block applies; a host containing a quote is excluded.
        let block = "Match originalhost \"*.sbx,!*'*\"\n  User sbxuser\n  ProxyCommand \"sbx\" ssh proxy '%n'\n";
        let config = resolve_str(&dir, block, "dev.sbx");
        assert_eq!(config.user.as_deref(), Some("sbxuser"));
        assert_eq!(
            config.proxy_command.as_deref(),
            Some("\"sbx\" ssh proxy '%n'")
        );
        // Negated pattern `*'*` excludes a host containing a single quote.
        assert!(resolve_str(&dir, block, "weird'host").user.is_none());
        // A host that does not match `*.sbx` is unaffected.
        assert!(resolve_str(&dir, block, "other").user.is_none());
    }

    #[test]
    fn unknown_keyword_does_not_break_resolution() {
        let dir = TempDir::new("unknownkw");
        let config = resolve_str(
            &dir,
            "Host dev\n  HostName 10.0.0.5\n  ForwardAgent yes\n  SomeFutureKeyword x\n",
            "dev",
        );
        assert_eq!(config.hostname.as_deref(), Some("10.0.0.5"));
    }

    #[test]
    fn include_recursion_is_capped() {
        let dir = TempDir::new("loop");
        // a includes b, b includes a: exceeds the depth cap.
        dir.write("a", "Include b\nHost dev\n  HostName 10.0.0.5\n");
        dir.write("b", "Include a\n");
        let path = dir.write("config", "Include a\n");
        let error = resolve_path(&path, "dev").unwrap_err();
        assert!(
            format!("{error:#}").contains("recursion"),
            "unexpected error: {error:#}"
        );
    }
}
