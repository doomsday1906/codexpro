<p align="center">
  <img src="docs/favicon.svg" width="72" height="72" alt="CodexPro logo">
</p>

<h1 align="center">CodexPro</h1>

<p align="center">
  Give ChatGPT local coding tools for repos you explicitly allow.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/codexpro"><img alt="npm" src="https://img.shields.io/npm/v/codexpro?style=flat-square"></a>
  <a href="https://github.com/rebel0789/codexpro/actions"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/rebel0789/codexpro/ci.yml?branch=main&style=flat-square"></a>
  <a href="https://github.com/rebel0789/codexpro/blob/main/LICENSE"><img alt="License" src="https://img.shields.io/github/license/rebel0789/codexpro?style=flat-square"></a>
  <a href="https://rebel0789.github.io/codexpro/"><img alt="Website" src="https://img.shields.io/badge/site-GitHub%20Pages-67e8f9?style=flat-square"></a>
</p>

## What it is

CodexPro is a local MCP server. It connects **your ChatGPT session** to **your machine** and **repos you allow**.

ChatGPT can read, search, edit, review, verify, import attachments, and write handoff plans. It stays inside those roots.

It is not a hosted SaaS product, model proxy, quota bypass, account pool, or remote shell service.

## Install

Needs:

- Node.js 20+
- A ChatGPT account that can create custom MCP plugins
- An HTTPS URL to your machine for ChatGPT web (tunnel or Tailscale Funnel)

```bash
npm install -g codexpro
cd /path/to/your/repo
codexpro setup
```

RepoConnect masks known token formats, private keys, URL passwords, Bearer values,
and long high-entropy credential literals. Ordinary code and numeric metrics pass.
A write containing a secret literal reports its exact line and column; replace
that literal with an environment lookup and retry.

## Connect in ChatGPT

1. `Settings -> Security and login` → turn **Developer mode** on (keep CSP enforcement on).
2. `Settings -> Plugins` → Plugins tab → **+** beside Search plugins.
3. Create a plugin named `CodexPro`.
4. Connection: **Server URL** → paste the URL CodexPro copied.
5. Authentication: **No Authentication / None** (change this if the form defaults to OAuth).

CodexPro auth is the token already in that URL. Do not share the URL.

| Open Plugins and click `+` | Complete the New Plugin form |
| --- | --- |
| ![Open Plugins and click the plus button](docs/images/chatgpt-plugins-add.png) | ![Complete the New Plugin form](docs/images/chatgpt-plugin-details.png) |

Daily use from the same repo:

```bash
codexpro start
```

If plugin creation fails, run `codexpro connection-test` and check whether ChatGPT requests reach the local server.

## What ChatGPT can do

With workspace write mode (the normal agent setup):

- read individual files or bounded batches, search, and inspect the repo
- edit with `write`, `edit`, or guarded `apply_patch`
- import ChatGPT attachments with `import_file`
- run allowlisted checks with `bash`
- run bounded managed verification jobs that survive session churn with `start_verification`, `wait_verification`, and `cancel_verification`
- review diffs with `show_changes`
- write plans under `.ai-bridge`
- export a context bundle for chats that cannot call tools

## Multiple projects

One CodexPro process can allow more than one repo:

```bash
codexpro settings set --project ~/code/web --project ~/code/api
codexpro settings show
codexpro start
```

Ask ChatGPT to `open_workspace` on an allowed project. `open_current_workspace` returns to the launch repo.

For two ChatGPT accounts or hard isolation, run two CodexPro processes on different ports and Server URLs.

## Commands

```bash
codexpro setup
codexpro start
codexpro start --root /path/to/repo
codexpro doctor
codexpro connection-test
codexpro settings
codexpro inspect
codexpro review
```

Useful modes:

```bash
codexpro start --no-bash
codexpro start --tool-mode minimal
codexpro start --tool-mode full
codexpro start --mode handoff
codexpro start --mode pro
codexpro start --headless
```

Opt-in tool cards:

```bash
CODEXPRO_TOOL_CARDS=1 codexpro start
```

Disable `.ai-bridge` handoff/context files (persistent workspace-profile switch):

```bash
codexpro settings set --ai-bridge off
codexpro settings set --ai-bridge on
codexpro settings show
```

When disabled, RepoConnect neither creates nor automatically consumes `.ai-bridge` artifacts. Existing files are left untouched. Restart required. `handoff` mode requires AI Bridge to be enabled.

## Public HTTPS options

ChatGPT web needs HTTPS:

```bash
codexpro start --tunnel cloudflare          # quick demo URL (changes)
codexpro ngrok --hostname your.ngrok-free.dev
codexpro stable --hostname codexpro.example.com --tunnel-name codexpro
codexpro tailscale --hostname your-device.your-tailnet.ts.net
codexpro start --tunnel none                # local only
```

Keep a stable token for stable hostnames:

```bash
mkdir -p ~/.codexpro
openssl rand -hex 32 > ~/.codexpro/http-token
chmod 600 ~/.codexpro/http-token
```

Prefer `Authorization: Bearer <token>` when the client supports headers. The `?codexpro_token=` query form is a personal compatibility fallback.

## Safety defaults

- Public tunnels require a CodexPro HTTP token (min 24 bytes)
- Writes stay hidden unless write mode is `workspace`
- Safe bash is the default
- Blocked paths cover `.env`, keys, `.git`, build caches, and similar
- Attachment import only accepts ChatGPT Apps SDK file objects from approved HTTPS hosts. Rejected hosts report a sanitized `hostname (initial URL / redirect N)` diagnostic without URL path, query, or signature.

Read [SECURITY.md](SECURITY.md) before exposing a tunnel.

## Update

```bash
npm install -g codexpro@latest
codexpro --version
```

Restart `codexpro start` after updating. Saved profiles under `~/.codexpro` stay in place.

## Development

```bash
npm install
npm run build
npm run smoke
npm run stress
npm run release:check
```

The source checkout and the installed runtime are separate. `npm run build` only
updates this checkout's `dist/`; `codexpro start` runs the package reached by the
`codexpro` executable on `PATH`. Do not permanently `npm link` the active source
checkout into that command. After an exact candidate is accepted and committed,
deploy it with the full commit SHA:

```bash
npm run deploy:local -- <full-40-character-commit-sha>
```

If the installed package remains under npm's verified global root but its
ordinary `codexpro` PATH executable is missing, the explicit recovery form is:

```bash
npm run deploy:local -- <full-40-character-commit-sha> --recover-missing-path
```

Recovery is refused if any `codexpro` executable is present but conflicts with
the verified global installation. It validates the existing global package and
its declared executable path, then uses the same exact build, package, rollback,
and final PATH readback checks. The receipt records
`missing_path_recovery_used`. If the prior package's declared executable was
already missing and deployment fails, rollback restores its prior contents but
does not make that incomplete installation usable.

The command refuses a dirty or mismatched checkout, resolves and verifies the
ordinary executable's package root and npm global target, builds and installs the
exact package, and reads back its embedded commit identity and package contents.
It changes package code only: saved profiles and state under `~/.codexpro` remain
in place, and the service is not restarted. After `DEPLOYED / READY FOR RESTART`,
Andrew restarts normally with `codexpro start`; Hestia can then confirm the live
`runtime_status` reports the deployed source commit and installed package root.
The runtime identity is embedded in the built package, so later changes to a
development checkout's Git HEAD cannot change an already-installed runtime's
reported identity. Builds without usable local Git metadata report source
identity as unavailable instead of inventing a commit.

Publish only from the CodexPro root:

```bash
cd /path/to/codexpro
npm run release:publish
```

## Docs

- [Website](https://rebel0789.github.io/codexpro/)
- [FAQ](FAQ.md)
- [Security](SECURITY.md)
- [Stable URL guide](DOMAIN_SETUP.md)
- [Changelog](CHANGELOG.md)
- [Contributors](CONTRIBUTORS.md)

RepoConnect delegation, explicit closeout, and its shared-helper ownership
limits are documented in [Hestia CLI Delegation](docs/HESTIA_DELEGATION.md).
