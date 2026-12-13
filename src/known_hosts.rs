//! OpenSSH `known_hosts` host-pattern matching that `russh` lacks.
//!
//! `russh`'s `check_known_hosts_path` matches the host field of an entry by
//! exact string (or via a hashed `|1|` entry), but not OpenSSH's `*` / `?`
//! wildcard patterns. Tooling such as Docker Sandboxes records a single
//! `*.sbx` entry covering every sandbox, so without wildcard support every
//! such host fails verification with a misleading "not listed" error.
//!
//! [`has_wildcard_match`] is the complementary check: it considers only
//! entries carrying a wildcard pattern (exact and hashed matching is left to
//! `russh`), so the two together cover the formats OpenSSH accepts.

use std::path::Path;

use anyhow::{Context, Result};
use russh::keys::{self, ssh_key::PublicKey};

/// Whether any `known_hosts` entry at `path` records `pubkey` for one of
/// `hosts` (connected at `port`) using a `*` / `?` wildcard host pattern.
///
/// Returns `Ok(false)` when the file is missing or holds no matching wildcard
/// entry; genuine read errors are reported.
pub fn has_wildcard_match(
    hosts: &[String],
    port: u16,
    pubkey: &PublicKey,
    path: &Path,
) -> Result<bool> {
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };

    // OpenSSH spells a non-default port into the host field as [host]:port.
    let lookups: Vec<String> = hosts
        .iter()
        .map(|host| {
            if port == 22 {
                host.clone()
            } else {
                format!("[{host}]:{port}")
            }
        })
        .collect();

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let hostspec = fields.next().unwrap_or("");
        // Marker entries (@cert-authority, @revoked) and hashed entries are
        // not wildcard patterns; russh handles hashed, revocation is out of
        // scope here.
        if hostspec.starts_with('@') || hostspec.starts_with("|1|") {
            continue;
        }
        // Exact matching is russh's job; only consider wildcard patterns.
        if !hostspec.contains('*') && !hostspec.contains('?') {
            continue;
        }
        let keydata = fields.next().and_then(|_| fields.next());
        let Some(keydata) = keydata else { continue };
        if !lookups
            .iter()
            .any(|lookup| hostspec_matches(lookup, hostspec))
        {
            continue;
        }
        let recorded = match keys::parse_public_key_base64(keydata) {
            Ok(key) => key,
            // An entry we cannot parse cannot verify; skip it.
            Err(_) => continue,
        };
        if recorded.algorithm() == pubkey.algorithm() && recorded == *pubkey {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether any comma-separated part of `hostspec` matches `lookup` as a
/// wildcard pattern.
fn hostspec_matches(lookup: &str, hostspec: &str) -> bool {
    hostspec
        .split(',')
        .any(|entry| wildcard_match(lookup, entry.trim()))
}

/// OpenSSH `known_hosts` host-pattern matching: `*` matches any run of
/// characters (including `.`), `?` matches exactly one. Iterative with
/// backtracking so multiple `*` work without recursion.
fn wildcard_match(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut t, mut p) = (0usize, 0usize);
    // Position after the most recent `*`, and how much of `text` it consumed.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            t += 1;
            p += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else {
            // Backtrack: let the last `*` swallow one more character.
            match star {
                Some((star_p, mut star_t)) => {
                    star_t += 1;
                    star = Some((star_p, star_t));
                    t = star_t;
                    p = star_p + 1;
                }
                None => return false,
            }
        }
    }
    // Trailing `*`s may match nothing.
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    t == text.len() && p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matches_docker_sbx_pattern() {
        assert!(wildcard_match("dev.sbx", "*.sbx"));
        assert!(wildcard_match("other.sbx", "*.sbx"));
        // `*` crosses dots.
        assert!(wildcard_match("a.b.example.com", "*.example.com"));
        assert!(!wildcard_match("example.com.evil.net", "*.example.com"));
        // `?` matches exactly one character.
        assert!(wildcard_match("dev1.sbx", "dev?.sbx"));
        assert!(!wildcard_match("dev.sbx", "dev?.sbx"));
        // Exact patterns still match.
        assert!(wildcard_match("dev.sbx", "dev.sbx"));
        assert!(!wildcard_match("dev.sbx", "dev2.sbx"));
        // Multiple wildcards.
        assert!(wildcard_match("host-1.example.com", "*-*.example.com"));
        // Empty pattern matches only empty text.
        assert!(wildcard_match("", "*"));
        assert!(!wildcard_match("x", ""));
    }

    #[test]
    fn hostspec_is_comma_separated() {
        assert!(hostspec_matches("dev.sbx", "foo,*.sbx"));
        assert!(hostspec_matches("dev.sbx", "*.sbx,bar"));
        assert!(!hostspec_matches("dev.sbx", "foo,bar"));
    }

    #[test]
    fn wildcard_entry_in_file_is_found() {
        let dir = std::env::temp_dir().join(format!(
            "ssh-terminal-kh-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("known_hosts");

        // Generate a key, record it under a wildcard, and verify.
        let key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
            .expect("generate key");
        let public = key.public_key();
        let base64 = <PublicKey as keys::PublicKeyBase64>::public_key_base64(public);
        std::fs::write(&path, format!("# comment\n*.sbx ssh-ed25519 {base64}\n")).expect("write");

        let hosts = vec!["dev.sbx".to_string()];
        assert!(
            has_wildcard_match(&hosts, 22, public, &path).expect("check"),
            "wildcard entry should match"
        );
        // A different key must not match.
        let other = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
            .expect("generate key");
        assert!(
            !has_wildcard_match(&hosts, 22, other.public_key(), &path).expect("check"),
            "different key must not match"
        );
        // A host outside the pattern must not match.
        let hosts = vec!["other".to_string()];
        assert!(
            !has_wildcard_match(&hosts, 22, public, &path).expect("check"),
            "non-matching host must not match"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_no_match_not_an_error() {
        let hosts = vec!["dev.sbx".to_string()];
        let key = keys::PrivateKey::random(&mut rand::rng(), keys::Algorithm::Ed25519)
            .expect("generate key");
        assert!(
            !has_wildcard_match(
                &hosts,
                22,
                key.public_key(),
                Path::new("/nonexistent/known_hosts")
            )
            .expect("check"),
        );
    }
}
