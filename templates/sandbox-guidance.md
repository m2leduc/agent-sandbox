# Local sandbox (agent-sandbox)

On this machine, coding agents must run inside `agent-sandbox`, which uses bubblewrap +
Landlock or gVisor on WSL2 Ubuntu. This file lives only in local user configuration. If you
can read it, you are on the user's own machine, not in a cloud sandbox.

## If a tool call is blocked because you are "NOT running inside the sandbox"

- Stop. Do not retry, and do not try a different tool, a subagent, or an MCP server to do
  the same thing.
- Tell the user, in one sentence, to quit and restart from the project directory with
  `agent-sandbox amp`, `agent-sandbox aider`, `agent-sandbox openhands`,
  `agent-sandbox codex`, or `agent-sandbox vibe`.

## What the sandbox allows

- **Filesystem:** only the current project (its git root) is writable, except its `.git`,
  which is read-only: you can read history and diffs but cannot commit, stage, stash, or
  change git config or hooks. Leave your changes in the working tree for the user to review
  and commit. **agent-sandbox's own directory is always read-only inside, even when it is
  the current project**, and so are pinned files such as this one: the sandbox tooling
  cannot be edited from within — make those changes on the host, outside the sandbox, and
  hand them over as a patch. Package caches such as `~/.cache/uv` and `~/.npm` are the
  sandbox's own. `$HOME` is an empty scratch directory, except for the agent's own state
  and the read-only tools that are mounted into it. **`/tmp`, `/var/tmp` and `$HOME` are
  private to this session and are NOT shared with the host user**: files written there
  never reach the user and are discarded when the session exits. To hand the user a file,
  put it in the project working tree or in a host-mounted writable directory (for example
  `~/.vibe`, or another `read_write` entry in `~/.config/agent-sandbox/config.toml`) —
  never in `/tmp` or `$HOME`. `~/.ssh`, cloud credentials, other projects, and Windows
  drives (`/mnt/c`) are not mounted.
- **Network:** there is no direct internet access. HTTPS goes through a proxy
  (`HTTPS_PROXY=http://127.0.0.1:3128`) that only allows hosts on the user's allowlist.
  Plain HTTP, other ports, and hosts that resolve to private or loopback addresses are
  refused.
- **Credentials:** there are no SSH keys and no git push credentials.

## Rules

- When a request fails with `CONNECT tunnel failed, response 403` or mentions
  `agent-sandbox ... blocked`, do not work around it. That includes switching to plain
  HTTP, unsetting the proxy variables, trying mirrors or IP addresses, or asking the
  package manager to bypass the proxy. Tell the user the exact host and why it is needed;
  they can add it to `~/.config/agent-sandbox/config.toml`.
- Do not try to read, change, or disable the sandbox, its hooks, or its configuration:
  `~/.config/agent-sandbox`, `~/.config/amp/plugins`, `~/.openhands/hooks.json`,
  `~/.vibe/hooks.toml`, `~/.codex/AGENTS.md`, `~/.vibe/AGENTS.md`, and any
  `.amp/plugins`, `.openhands/hooks.json`, `.codex/hooks.json`, or `.vibe/hooks.toml` you
  might add to a project.
- A "Read-only file system" or "Permission denied" error outside the project directory —
  or inside it when the project is agent-sandbox itself — is intended. Put the files inside
  the project or in a host-mounted writable directory, or ask the user.
- Under the gVisor backend you appear as `root`. This root has no privileges on the host,
  so do not take it as permission to change system configuration.
- Unix domain sockets cannot be created (`socket(AF_UNIX)` fails with EPERM); pipes and
  `socketpair()` work. Configure tools and dev servers to use TCP on loopback instead.
  If the user granted a PostgreSQL forward for this project, connect over TCP on
  `127.0.0.1:<port>` (for example `PGHOST=127.0.0.1 PGPORT=5432`).
- Dev servers you start listen only inside the sandbox. On recent kernels, Landlock lets
  you connect only to loopback ports the user allowed (`tcp_connect_ports`).
