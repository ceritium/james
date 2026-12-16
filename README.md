# james

Lends secrets from 1Password to coding agents for a limited time, approved with Touch ID.

You define profiles: named sets of secrets. An agent asks for a profile, you approve it with your fingerprint, and commands that agent session runs get those secrets as environment variables until the grant expires. Nothing else on the machine gets access to your 1Password account.

macOS on Apple Silicon only. Requires the 1Password desktop app with **Settings → Developer → Integrate with other apps** enabled.

## Install

On macOS 14 or later, with Homebrew:

```sh
brew install ceritium/tap/james
brew services start james
```

With Nix, `nix profile add github:ceritium/james` installs the same release binary, and `.#source` builds it instead (needs `sandbox = false` to sign it). Follow `main`, not a tag: the flake at a tag still names the previous release.

By hand, from the [latest release](https://github.com/ceritium/james/releases/latest):

```sh
gh release download --repo ceritium/james
shasum -a 256 -c SHA256SUMS
gh attestation verify james-darwin-arm64.tar.gz --repo ceritium/james   # built by this repo's workflow
tar -xzf james-darwin-arm64.tar.gz james
mkdir -p ~/.local/bin && mv james ~/.local/bin/
```

Download with `gh` or `curl`, not a browser: the binary is not notarized, so Gatekeeper blocks it once a browser marks it as quarantined.

From source:

```sh
make install          # builds, signs with the hardened runtime, installs to ~/.local/bin
```

Then run `james skill-install` to teach Claude Code to use james (`--dir` for other agents).

Without Homebrew's service, run `james daemon` as a LaunchAgent with `KeepAlive`, or by hand in a terminal. It exits when an upgrade replaces its binary, and launchd starts the new one.

## Configure

`~/.config/james/config.yaml`, owned by you and not writable by group or others (`chmod 600`):

```yaml
providers:
  1password:
    default_account: YOUR_ACCOUNT_UUID   # or sign-in address

anchors: [claude]   # agent processes a grant binds to

profiles:
  restic:
    ttl: 1h
    secrets:
      RESTIC_PASSWORD: op://Personal/restic/password
  deploy:
    ttl: 30m
    secrets:
      CLOUDFLARE_API_TOKEN: op://scripts/cloudflare/credential
      AWS_SECRET_ACCESS_KEY:
        ref: op://Work/aws/secret
        account: work.1password.com
  github:
    ttl: 2h
    ssh_keys:
      - op://Personal/GitHub SSH/private key?ssh-format=openssh
```

To add a profile whose secrets are not in 1Password yet, run `james new-profile deploy` in a terminal. It asks for the variables without showing their values, and after Touch ID it stores them in a new 1Password item and appends the profile to the config.

Profiles with `ssh_keys` set `SSH_AUTH_SOCK` to the daemon's SSH agent. The agent signs only for processes under an agent session holding a grant for that profile; to everything else it is empty. Keys never leave the daemon.

## Use

```sh
james run -p restic -- restic backup ~/Documents   # prompts once, then reuses the grant
james run -p github -- git push                    # SSH keys through the daemon's agent
james bond deploy --reason "deploy staging"        # approve up front
james run --secret TOKEN=op://Personal/x/token -- ./script   # one-off; prompts every time
james list                                         # active grants
james revoke deploy                                # or --all
james profiles
james new-profile deploy                           # store new secrets and add a profile
james log -f                                       # audit log; -p PROFILE, --since 2h, --json
```

## How it works

- A per-user daemon is the only process that talks to 1Password. Run it with a LaunchAgent (`james daemon`, `KeepAlive`); the CLI never starts it, so it never inherits an agent's environment.
- The daemon accepts only clients that are the exact same signed `james` binary, checked through the socket's audit token and code signature, not the PID.
- A grant binds to the nearest ancestor process named in `anchors` (PID plus start time). It ends when it expires, when it is revoked, or when that agent process exits. Without an agent ancestor, every run prompts.
- One-off `--secret` refs always prompt and are never reused.
- james writes to 1Password only in `james new-profile`, which creates one item and always prompts. It never edits or deletes items.
- Every approval and use is appended to `~/Library/Logs/james/audit.jsonl`, without values.

## Limits

- SSH private keys are fetched from 1Password for each signature and wiped afterwards; only public keys are cached. Wiping RSA keys is best effort in Go.
- Build with `make install`: a plain `go build` lacks the hardened runtime, so root could read secrets from daemon memory (the daemon logs a warning).
- The child process receives secrets as environment variables and can do anything with them. `james run` drops variables that load extra code into it (`NODE_OPTIONS`, `BASH_ENV`, `DYLD_*`, `GIT_SSH_COMMAND`…).
- Any process the agent spawns during a grant can use that profile.
- Grants live in daemon memory; they are lost when the daemon restarts.
- Each build has its own code signature, and the CLI refuses a daemon from another build. Keep a single install.

## Releasing

1. List notable changes under `Unreleased` in [CHANGELOG.md](CHANGELOG.md) as they land.
2. On an up-to-date `main`, run `make release VERSION=0.2.0`. It moves those notes under the version, commits and tags, all locally. A suffix, as in `0.2.0-rc.1`, makes it a prerelease.
3. Run the `git push` it prints. The tag starts the [Release workflow](.github/workflows/release.yml), which runs CI again, builds the archive and creates the GitHub release.
4. Run `git pull` once it finishes: unless it is a prerelease, the workflow also updates the [Homebrew tap](https://github.com/ceritium/homebrew-tap) and commits the new version of the Nix flake to `main`.

If GitHub has no macOS runner free for 15 minutes, it cancels the job and the workflow fails. The [Retry workflow](.github/workflows/retry.yml) resumes it, up to 8 attempts in all; after that, run `gh run rerun RUN_ID --failed`.

The tap needs a deploy key with write access in the `HOMEBREW_TAP_DEPLOY_KEY` secret.

## License

[MIT](LICENSE)
