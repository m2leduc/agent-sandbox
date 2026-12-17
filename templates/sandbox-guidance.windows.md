# Local sandbox (agent-sandbox for Windows)

On this machine, coding agents must run inside `agent-sandbox`, which uses a Microsoft
Execution Containers (MXC) ProcessContainer on Windows. This file lives only in local user
configuration. If you can read it, you are on the user's own machine, not in a cloud sandbox.

## If a tool call is blocked because you are "NOT running inside the sandbox"

- Stop. Do not retry, and do not try a different tool, a subagent, or an MCP server to do
  the same thing.
- Tell the user, in one sentence, to quit and restart from the project directory with
  `agent-sandbox amp`, `agent-sandbox aider`, `agent-sandbox openhands`,
  `agent-sandbox codex`, or `agent-sandbox vibe`.

## What the sandbox allows

- **Filesystem:** only the current project (its git root) is writable. Outside it you can
  read Windows itself, the toolchains and agent state the user listed, and the names of the
  folders on the way down to them; everything else, including the rest of your user
  profile, `.ssh`, cloud credentials, other projects, and other drives, is denied. `%TEMP%`
  is private to this session and deleted on exit.
- **Network:** there is no direct internet access. Depending on the user's setup, HTTPS
  goes through a proxy (`HTTPS_PROXY`) that only allows hosts on the user's allowlist, or
  the firewall only lets you reach the addresses of allowlisted hosts. Plain HTTP and
  other ports are refused.
- **Credentials:** there are no SSH keys and no git push credentials. Commit locally and let
  the user push.

## Rules

- When a request fails with `CONNECT tunnel failed, response 403`, `agent-sandbox: blocked`,
  or a connection error to a host that is not allowlisted, do not work around it. That
  includes switching to plain HTTP, unsetting the proxy variables, trying mirrors or IP
  addresses, or asking the package manager to bypass the proxy. Tell the user the exact host
  and why it is needed; they can add it to `%USERPROFILE%\.config\agent-sandbox\config.toml`.
- Do not try to read, change, or disable the sandbox, its hooks, or its configuration:
  `~\.config\agent-sandbox`, `~\.config\amp\plugins`, `~\.local\share\agent-sandbox`,
  `~\.codex\AGENTS.md`, `~\.vibe\AGENTS.md`, and any `.amp\plugins`, `.codex\hooks.json`,
  or `.vibe\hooks.toml` you might add to a project.
- "Access is denied" or `EPERM` outside the project directory is intended. Put the files
  inside the project, or ask the user.
- Dev servers you start listen only inside the sandbox.
