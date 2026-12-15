# Changelog

Notable changes to james, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- A Homebrew formula: `brew install ceritium/tap/james`.

### Changed

- The Nix flake installs the release binary; `.#source` builds from source.

## 0.1.0 - 2026-12-15

### Added

- Profiles: named sets of 1Password secrets that `james run` and `james bond` lend to an agent session for a limited time, approved with Touch ID.
- An approval window that shows who asks, why, for which variables and for which command, with a choice of duration. Without a Touch ID sensor it falls back to the system prompt, which accepts an Apple Watch.
- Grants bound to the agent process that asked. They end when they expire, when `james revoke` ends them or when that process exits.
- `james new-profile`, which stores new secrets in one new 1Password item and adds a profile for them, always behind Touch ID.
- SSH keys in profiles, served by an agent that fetches the private key from 1Password for each signature and never hands it out.
- One-off secrets with `james run --secret`, approved on every run.
- An audit log of approvals and uses, without values, read with `james log`.
- `james skill-install`, which teaches coding agents to use james.
- A daemon that accepts only clients running the exact same signed binary and runs with the hardened runtime.
- Removal of variables that load extra code, such as `NODE_OPTIONS` and `DYLD_*`, before a command receives secrets.
- A Nix flake.
