//! Host-to-remote path mapping and working-directory resolution.
//!
//! A mapping `hostPrefix=remotePrefix` rewrites any host directory that lies
//! under `hostPrefix` to the corresponding location under `remotePrefix`. The
//! remote prefix is inserted verbatim into the remote shell command, so it may
//! contain shell constructs such as `$HOME` that expand on the remote side.

use std::path::{Component, Path, PathBuf};

use anyhow::{Result, bail};

/// Wrap `s` in single quotes for safe inclusion in a POSIX shell command,
/// escaping any embedded single quotes.
pub fn single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Expand a leading `~` or `~/...` to the current user's home directory. Any
/// other use of `~` is left untouched.
pub fn expand_home(path: &str) -> String {
    if path == "~" {
        return match home_dir() {
            Some(home) => home.to_string_lossy().into_owned(),
            None => path.to_string(),
        };
    }
    if let (Some(home), Some(rest)) = (home_dir(), path.strip_prefix("~/")) {
        return home.join(rest).to_string_lossy().into_owned();
    }
    path.to_string()
}

/// The current user's home directory, if it can be determined.
pub fn home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.is_empty() {
                return Some(PathBuf::from(profile));
            }
        }
        let drive = std::env::var("HOMEDRIVE").ok()?;
        let path = std::env::var("HOMEPATH").ok()?;
        Some(PathBuf::from(format!("{drive}{path}")))
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// Lexically clean a path: collapse `.`, `..`, and duplicate separators.
pub fn clean_path(path: &str) -> String {
    let mut cleaned = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::Prefix(prefix) => cleaned.push(prefix.as_os_str()),
            Component::RootDir => cleaned.push(std::path::MAIN_SEPARATOR_STR),
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            Component::Normal(part) => cleaned.push(part),
        }
    }
    cleaned.to_string_lossy().into_owned()
}

/// Make `path` absolute relative to the process working directory, then clean
/// it. Used for host-side prefixes and working directories.
pub fn make_absolute(path: &str) -> String {
    if Path::new(path).is_absolute() {
        return clean_path(path);
    }
    match std::env::current_dir() {
        Ok(cwd) => clean_path(&cwd.join(path).to_string_lossy()),
        Err(_) => clean_path(path),
    }
}

/// A single `hostPrefix=remotePrefix` mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMapping {
    /// Cleaned, absolute path on the machine running the server.
    pub host_prefix: String,
    /// Inserted verbatim into the remote shell command; may contain
    /// unexpanded shell constructs like `$HOME`.
    pub remote_prefix: String,
}

/// Parse one `hostPrefix=remotePrefix` entry. Returns `None` for malformed
/// entries (no `=`, or an empty side).
pub fn parse_mapping(entry: &str) -> Option<PathMapping> {
    let (host, remote) = entry.split_once('=')?;
    let host = host.trim();
    let remote = remote.trim();
    if host.is_empty() || remote.is_empty() {
        return None;
    }

    let host_prefix = make_absolute(&expand_home(host));

    // Normalize the remote prefix by trimming a trailing slash so that
    // concatenation with a leading-slash relative path never doubles up.
    let remote_prefix = if remote.len() > 1 {
        remote.trim_end_matches('/').to_string()
    } else {
        remote.to_string()
    };

    Some(PathMapping {
        host_prefix,
        remote_prefix,
    })
}

/// Configured mappings, sorted so the most specific (longest) host prefix
/// wins when prefixes are nested.
#[derive(Debug, Clone, Default)]
pub struct PathMappings {
    mappings: Vec<PathMapping>,
}

impl PathMappings {
    /// Take an already-parsed list of mappings and sort it so the most
    /// specific (longest) host prefix wins when prefixes are nested.
    pub fn sorted(mut mappings: Vec<PathMapping>) -> Self {
        // Stable sort by host-prefix length, descending.
        mappings.sort_by_key(|m| std::cmp::Reverse(m.host_prefix.len()));
        Self { mappings }
    }

    /// Translate an absolute host directory to its remote counterpart.
    /// Returns the remote prefix (which may contain unexpanded shell
    /// constructs) and the literal relative suffix.
    pub fn map<'a>(&'a self, host_dir: &'a str) -> Option<(&'a str, &'a str)> {
        for mapping in &self.mappings {
            if paths_eq(host_dir, &mapping.host_prefix) {
                return Some((&mapping.remote_prefix, ""));
            }
            if let Some(rel) = strip_dir_prefix(host_dir, &mapping.host_prefix) {
                return Some((&mapping.remote_prefix, rel));
            }
        }
        None
    }
}

/// Compare two path prefixes. Matching is case-insensitive on Windows
/// (ASCII folding), where case is not significant.
fn paths_eq(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// If `dir` lies directly under `prefix` (i.e. starts with `prefix` followed
/// by a path separator), return the relative suffix including its leading
/// separator.
fn strip_dir_prefix<'a>(dir: &'a str, prefix: &str) -> Option<&'a str> {
    if cfg!(windows) {
        let (head, rest) = dir.split_at_checked(prefix.len())?;
        if !head.eq_ignore_ascii_case(prefix) {
            return None;
        }
        let mut chars = rest.chars();
        match chars.next() {
            Some('/') | Some('\\') => Some(rest),
            _ => None,
        }
    } else {
        let rest = dir.strip_prefix(prefix)?;
        rest.starts_with('/').then_some(rest)
    }
}

/// Resolves requested host working directories to remote `cd` targets.
#[derive(Debug, Clone)]
pub struct PathMapper {
    mappings: PathMappings,
    default_cwd: String,
    allow_unmapped: bool,
}

impl PathMapper {
    pub fn new(mappings: PathMappings, default_cwd: String, allow_unmapped: bool) -> Self {
        Self {
            mappings,
            default_cwd,
            allow_unmapped,
        }
    }

    /// Resolve a requested host working directory (possibly relative, possibly
    /// `~`-prefixed) to a shell token suitable for `cd` on the remote host,
    /// plus a human-readable rendering of the resolved remote path.
    ///
    /// A `None` token means "do not change directory" (run in the remote
    /// home). An error is returned when no mapping matches and unmapped
    /// directories are not allowed.
    pub fn resolve(&self, cwd: Option<&str>) -> Result<(Option<String>, String)> {
        let host_dir = match cwd.map(str::trim).filter(|dir| !dir.is_empty()) {
            Some(dir) => {
                let expanded = expand_home(dir);
                if Path::new(&expanded).is_absolute() {
                    expanded
                } else {
                    let base = if self.default_cwd.is_empty() {
                        std::env::current_dir()
                            .map(|dir| dir.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    } else {
                        self.default_cwd.clone()
                    };
                    if base.is_empty() {
                        expanded
                    } else {
                        Path::new(&base)
                            .join(&expanded)
                            .to_string_lossy()
                            .into_owned()
                    }
                }
            }
            None => self.default_cwd.clone(),
        };

        if host_dir.is_empty() {
            return Ok((None, String::new()));
        }
        let host_dir = clean_path(&host_dir);

        if let Some((prefix, rel)) = self.mappings.map(&host_dir) {
            let token = if rel.is_empty() {
                prefix.to_string()
            } else {
                format!("{prefix}{}", single_quote(rel))
            };
            return Ok((Some(token), format!("{prefix}{rel}")));
        }

        if self.allow_unmapped {
            return Ok((Some(single_quote(&host_dir)), host_dir));
        }

        bail!(
            "no path mapping matches host directory {host_dir:?}; \
             add a --path entry or enable --allow-unmapped"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_quote_escapes_embedded_quotes() {
        assert_eq!(single_quote("abc"), "'abc'");
        assert_eq!(single_quote("it's"), "'it'\\''s'");
    }

    #[test]
    fn clean_path_collapses_dots_and_separators() {
        assert_eq!(clean_path("/a/b/../c/./d//"), "/a/c/d");
        assert_eq!(clean_path("a/./b"), "a/b");
        assert_eq!(clean_path("/.."), "/");
        assert_eq!(clean_path(""), "");
    }

    #[test]
    fn mapping_requires_both_sides() {
        assert!(parse_mapping("novalue").is_none());
        assert!(parse_mapping("=remote").is_none());
        assert!(parse_mapping("host=").is_none());
        let mapping = parse_mapping("/host=~/remote").unwrap();
        assert_eq!(mapping.remote_prefix, "~/remote");
    }

    #[test]
    fn remote_prefix_trailing_slash_is_trimmed() {
        let mapping = parse_mapping("/host=/remote/").unwrap();
        assert_eq!(mapping.remote_prefix, "/remote");
        // A lone "/" is kept verbatim.
        let mapping = parse_mapping("/host=/").unwrap();
        assert_eq!(mapping.remote_prefix, "/");
    }

    #[test]
    fn longest_mapping_wins() {
        let mappings = PathMappings::sorted(vec![
            parse_mapping("/code=/remote/code").unwrap(),
            parse_mapping("/code/local/ssh-terminal=/remote/repo").unwrap(),
        ]);
        let (prefix, rel) = mappings.map("/code/local/ssh-terminal/src").unwrap();
        assert_eq!(prefix, "/remote/repo");
        assert_eq!(rel, "/src");
        let (prefix, rel) = mappings.map("/code/other").unwrap();
        assert_eq!(prefix, "/remote/code");
        assert_eq!(rel, "/other");
    }

    #[test]
    fn prefix_must_be_followed_by_a_separator() {
        let mappings = PathMappings::sorted(vec![parse_mapping("/code=/remote/code").unwrap()]);
        // "/codebase" is NOT under "/code".
        assert!(mappings.map("/codebase").is_none());
        assert!(mappings.map("/code").is_some());
    }

    #[test]
    fn resolve_uses_default_cwd_for_empty_input() {
        let mapper = PathMapper::new(
            PathMappings::sorted(vec![parse_mapping("/code=$HOME/code").unwrap()]),
            "/code/project".to_string(),
            false,
        );
        let (token, human) = mapper.resolve(None).unwrap();
        assert_eq!(token.as_deref(), Some("$HOME/code'/project'"));
        assert_eq!(human, "$HOME/code/project");

        let (token, human) = mapper.resolve(Some("  ")).unwrap();
        assert_eq!(token.as_deref(), Some("$HOME/code'/project'"));
        assert_eq!(human, "$HOME/code/project");
    }

    #[test]
    fn resolve_rejects_unmapped_directories() {
        let mapper = PathMapper::new(
            PathMappings::sorted(vec![parse_mapping("/code=$HOME/code").unwrap()]),
            String::new(),
            false,
        );
        let err = mapper.resolve(Some("/tmp")).unwrap_err();
        assert!(err.to_string().contains("no path mapping matches"));
    }

    #[test]
    fn resolve_allows_unmapped_directories_verbatim() {
        let mapper = PathMapper::new(PathMappings::default(), String::new(), true);
        let (token, human) = mapper.resolve(Some("/tmp/x")).unwrap();
        assert_eq!(token.as_deref(), Some("'/tmp/x'"));
        assert_eq!(human, "/tmp/x");
    }

    #[test]
    fn resolve_without_mappings_runs_in_remote_home() {
        let mapper = PathMapper::new(PathMappings::default(), String::new(), false);
        let (token, human) = mapper.resolve(None).unwrap();
        assert_eq!(token, None);
        assert_eq!(human, "");
    }
}
