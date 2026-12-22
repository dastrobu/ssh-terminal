# Release Process

This document describes how to create and publish a new release of `ssh-terminal`.
Releases are built with [cargo-dist](https://github.com/axodotdev/cargo-dist).

---

## Prerequisites

1. **Homebrew Tap Repository**: A GitHub repository named `homebrew-tap` under your account
   - Example: `https://github.com/dastrobu/homebrew-tap`
   - Used to publish the Homebrew formula for macOS and Linux users.

2. **GitHub Personal Access Token for Homebrew**:
   - A GitHub Personal Access Token (classic) with `repo` scope.
   - Stored as a secret named `HOMEBREW_TAP_TOKEN` in the repository settings:
     `https://github.com/dastrobu/ssh-terminal/settings/secrets/actions`

---

## Release Steps

### 1. Prepare for Release

Ensure all changes are committed, tested, and pushed to `main`:

```bash
git checkout main
git pull origin main
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Verify that the CI workflow has passed on GitHub:
https://github.com/dastrobu/ssh-terminal/actions

### 2. Bump the Version

cargo-dist derives the release version from `Cargo.toml`, and the pushed tag
must match it. Bump `version` in `Cargo.toml` (e.g. to `0.1.0`).

`main` is a protected branch (pull requests, required status checks, and
verified commit signatures), so the version bump must land via a PR:

```bash
git checkout -b chore/release-v0.1.1
# ...bump version in Cargo.toml...
git commit -am "Release v0.1.1"
git push -u origin chore/release-v0.1.1
gh pr create --fill
# after CI passes:
gh pr merge --merge
```

### 3. Test the Release Plan Locally (Optional Dry-Run)

```bash
cargo dist plan
```

This validates the configuration and prints the artifacts that will be built:
archives for macOS (`aarch64`/`x86_64-apple-darwin`), Linux
(`aarch64`/`x86_64-unknown-linux-gnu`), and Windows
(`aarch64`/`x86_64-pc-windows-msvc`), plus shell/PowerShell installers,
checksums, and the Homebrew formula.

To build the platform-independent artifacts locally:

```bash
cargo dist build --artifacts=global
# outputs land in target/distrib/
```

### 4. Create and Push a Version Tag

```bash
# Create an annotated tag matching the Cargo.toml version
git tag -a v0.1.1 -m "Release v0.1.1"

# Push the tag to GitHub
git push origin v0.1.1
```

> **Note:** Always use an annotated tag (`-a` flag) rather than a lightweight tag.

### 5. GitHub Actions Automated Pipeline

Pushing the tag triggers `.github/workflows/release.yml`:

1. Runs `dist plan`/`dist host` to compute the release manifest.
2. Builds binaries natively on each platform's runner:
   - macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`)
   - Linux (`aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`)
   - Windows (`aarch64-pc-windows-msvc`, `x86_64-pc-windows-msvc`)
3. Packages archives (`.tar.xz` / `.zip`), SHA256 checksums, shell and
   PowerShell installers, and the Homebrew formula.
4. Creates the GitHub Release with all artifacts.
5. Commits the updated formula to `dastrobu/homebrew-tap`.

Pull requests also run the workflow's `plan` step to catch configuration
errors early.

### Notes on the Release Configuration

- `.github/workflows/release.yml` is **generated** by cargo-dist. After
  changing `dist-workspace.toml`, regenerate it with:

  ```bash
  dist generate --mode ci
  dist generate --mode ci --check   # verify it matches
  ```

  Never edit `release.yml` by hand; customizations belong in
  `dist-workspace.toml` (or `.github/build-setup.yml`, see below).

- The Windows x64 build needs **NASM** (required by `aws-lc-sys`, russh's
  crypto backend), which the GitHub runner image no longer ships. This is
  handled entirely in config:
  - `[dist.dependencies.chocolatey] nasm = "*"` installs NASM via Chocolatey.
  - `github-build-setup = "../build-setup.yml"` injects the steps from
    `.github/build-setup.yml` into the build jobs; the path is relative to
    `.github/workflows/`. The step appends `C:\Program Files\NASM` to the
    job's `GITHUB_PATH`, because Chocolatey only updates the machine PATH,
    which already-running job steps don't see.

### 6. Verify the Release

#### Check GitHub Release

1. Navigate to: https://github.com/dastrobu/ssh-terminal/releases
2. Verify release notes and check all artifacts, e.g.:
   - `ssh-terminal-aarch64-apple-darwin.tar.xz`
   - `ssh-terminal-x86_64-apple-darwin.tar.xz`
   - `ssh-terminal-aarch64-unknown-linux-gnu.tar.xz`
   - `ssh-terminal-x86_64-unknown-linux-gnu.tar.xz`
   - `ssh-terminal-aarch64-pc-windows-msvc.zip`
   - `ssh-terminal-x86_64-pc-windows-msvc.zip`
   - `sha256.sum`

#### Test Homebrew Installation

```bash
brew tap dastrobu/tap
brew install ssh-terminal
ssh-terminal --version
```

---

## Redoing a Release

If a release needs to be recreated:

```bash
# Delete the local tag
git tag -d v0.1.1

# Delete the remote tag
git push origin :refs/tags/v0.1.1

# Delete the GitHub Release from the web interface

# Recreate and push tag
git tag -a v0.1.1 -m "Release v0.1.1"
git push origin v0.1.1
```
