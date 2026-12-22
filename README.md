# agent-sandbox

Runs coding agents (Amp, Aider, OpenHands, Codex, Mistral Vibe) on stock Ubuntu under WSL2
inside a sandbox whose only network route is a domain allowlist. Each agent also gets a
guard that refuses to work if you forget to start it through the sandbox. A native Windows
version built on Microsoft Execution Containers is described in [Windows](#windows).

```
agent-sandbox amp            # or: aider, openhands, codex, vibe, or no argument for a sandboxed shell
agent-sandbox --backend gvisor amp
```

```
 host (WSL2 Ubuntu)                                 sandbox
┌─────────────────────────────────┐    ┌──────────────────────────────────────────┐
│ agent-sandbox (launcher)        │    │ bwrap namespaces + Landlock + seccomp    │
│   │                             │    │   or gVisor (runsc, user-space kernel)   │
│   ├─ squid (loopback, random    │    │                                          │
│   │   port) ◀─ socat ◀──────────┼────┼── proxy.sock ◀─ relay 127.0.0.1:3128     │
│   │   CONNECT allowlist, no     │    │                     ▲                    │
│   │   private IPs               │    │                     │                    │
│   │                             │    │      HTTPS_PROXY ── agent + its tools    │
│   └─ session token ─────────────┼───▶│ /run/agent-sandbox/session/token         │
└─────────────────────────────────┘    │ project rw · $HOME tmpfs · /usr,/etc ro  │
                                       └──────────────────────────────────────────┘
```

## Landlock, bubblewrap and gVisor

The three overlap less than it seems, and they don't all stack.

| | bubblewrap | Landlock | gVisor |
|---|---|---|---|
| What it is | Unprivileged namespace and mount setup (what exists) | An LSM: access control on what exists | A user-space kernel that implements Linux syscalls itself |
| Filesystem | Builds a new mount view: bind only what you list, read-only or read-write | Allow-lists path trees per access right (read, write, exec, rename, truncate, ioctl) | Its own VFS, backed by the bind mounts you configure |
| Network | `--unshare-net` is all or nothing: loopback only | TCP `bind`/`connect` **by port number** since Linux 6.7 (ABI 4). No hostnames, no UDP | `--network=none` is loopback only. Its netstack is otherwise all or nothing |
| Syscalls | Optional seccomp filter (`--seccomp`) | Not a syscall filter | Intercepts every syscall. The host kernel only sees the Sentry's small, seccomp-confined set. Can also enforce an OCI seccomp profile on the app (`--oci-seccomp`) |
| Cost | Near zero | Near zero | Slower file I/O and process startup. Some syscalls are unsupported |

Notes on your assumptions:

- **Landlock is not network-blind.** On recent kernels it restricts TCP ports, but it
  can never express "only ampcode.com". bubblewrap can't either. A domain allowlist needs
  a proxy. Here, no backend gives the sandbox any network route except a Unix socket
  that socat forwards to a per-session Squid on the host, which accepts only
  `CONNECT host:443` for allowlisted hosts (see [Egress proxy](#egress-proxy)). Landlock additionally limits loopback `connect()` to the proxy port when the
  kernel supports it. WSL 6.6.x kernels have Landlock ABI 3 (no network rules), and the
  6.18 line has ABI 6 or later (TCP rules and IPC scoping). Run `agent-sandbox doctor` to see what yours has.
- **gVisor is not a per-syscall block list.** It replaces the kernel the agent talks to.
  Blocking specific dangerous calls is seccomp's job, so both backends also apply the
  [seccomp policy](#seccomp) below.
- **They can't all be stacked.** Landlock forbids `mount`/`pivot_root`, so it has to be
  applied *after* bubblewrap builds the sandbox (that's what `sandbox_init.py` does).
  gVisor does not implement Landlock (it returns `ENOSYS`), and runsc can't start under
  Landlock. So there are two backends:
  - **`bwrap` (default):** bubblewrap namespaces + seccomp + Landlock as a second check of
    the filesystem policy. Landlock's rules are additive and follow the directory hierarchy
    across mounts, so it independently enforces the policy only *outside* the read-write
    roots: read-only pins nested inside a read-write parent (`$HOME`, the project) are
    enforced by the read-only bind mount alone, and a launcher bug that bind-mounted one of
    them read-write would not be caught by Landlock there.
  - **`gvisor`:** rootless runsc with an OCI spec that has the same mounts, the same
    seccomp policy (`--oci-seccomp`), and `--network=none --host-uds=open` (only to reach
    the proxy socket). Choose it when you want host-kernel attack surface reduction more
    than speed.

## Seccomp

One policy in [`libexec/seccomp_policy.py`](libexec/seccomp_policy.py), compiled two ways:

- **bwrap:** libseccomp (`python3-seccomp`) compiles it to BPF for `bwrap --seccomp`.
  libseccomp emits the architecture check and sends x32 (bit 30) and i386 syscalls to
  ENOSYS. A hand-written filter that only checks x86_64 syscall numbers misses those, and
  CoSAI reports that frontier models found exactly this bypass on their own.
- **gVisor:** the same rules as an OCI profile, enforced inside the Sentry. runsc also
  confines its own host syscalls with built-in seccomp filters.

Denied: nested namespaces and mounts (`unshare`, `setns`, `clone` with `CLONE_NEW*`,
`mount`, the new mount API), kernel surfaces with a long CVE history (`io_uring_*`, `bpf`,
`userfaultfd`, `perf_event_open`, keyrings), process inspection (`ptrace`,
`process_vm_*`), host administration (modules, kexec, reboot, swap), the
`TIOCSTI`/`TIOCLINUX` terminal injection ioctls, and every socket family except
`AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` (and `socketpair()` only for `AF_UNIX`);
families above the known range are denied too, so a future kernel's new address family is
denied by default. `personality()` is denied outright. The family rule blocks `AF_VSOCK`, the
channel WSL2 uses to reach Windows, which network namespaces don't isolate. `strace` and
`gdb` don't work inside.

**No Unix sockets for the agent.** `sandbox_init.py` starts the proxy bridge, which needs
a Unix socket, and then loads a second filter (in both backends) that denies
`socket(AF_UNIX)` to the agent and everything it starts. A host socket that happens to be
in a mounted path is otherwise reachable: `connect()` on a Unix socket ignores read-only
mounts, and gVisor's `--host-uds=open`, needed for the proxy socket, forwards to the host.
`socketpair()` is still allowed (AF_UNIX only). Its sockets are anonymous and can't reach
anything, and
Node, Bun and Python use it for child-process pipes. Tools that listen on or connect to a
named Unix socket inside the sandbox, such as a local PostgreSQL socket, a Docker client,
or Python's `multiprocessing.Manager`, fail with `EPERM`; use TCP on a loopback port instead.

## Egress proxy

The proxy is stock software, not custom code:

- **Squid**, packaged and security-patched by Ubuntu, runs per session as your user on a
  random loopback port. Its config is a CONNECT-only allowlist:
  1. Deny anything that isn't `CONNECT`, and any port not listed.
  2. Deny names not on the allowlist. This check runs before any DNS lookup, so the proxy
     can't be used for DNS exfiltration.
  3. Deny names that resolve to loopback, private, link-local or metadata addresses (the
     WSL VM, the Windows host, the LAN).
- **socat** (host side) and a small Python relay (in-sandbox, `PR_SET_DUMPABLE=0`, never
  execs) carry bytes across the Unix socket boundary.
- An explicit `[network] deny` list (global, or per project under
  `[project."<path>".network]`) is checked **before** the allowlist, so a denial wins even
  over a `*.wildcard` allow entry. Use it to declare exceptions with a comment — for
  example `deny = ["raw.githubusercontent.com"]  # exfiltration channel` — instead of
  relying on omission. An exact host listed in both `allow` and `deny` is a config error
  and the launcher refuses to start; the exit report labels such blocks
  "on the deny list".
- The host hop (socat → Squid) is TLS with a per-session CA and server certificate
  (`https_port` + `socat OPENSSL ...,verify=1`), so a local process that squats the
  loopback port cannot impersonate the proxy — it would need a certificate signed by a
  CA that exists only inside the session directory. The agent-facing hop stays plain
  HTTP `CONNECT` on the sandbox's own loopback: no agent ever sees or trusts this CA,
  so Antigravity, Claude, Codex, Vibe, Aider, OpenHands, etc. all work unchanged.
- Squid checks the `CONNECT` hostname only; the TLS SNI inside the tunnel is not
  inspected. An `ssl_bump peek` used to be configured for that, but it never fired on
  this TLS host hop (Squid 6 refuses `ssl-bump` on an `https_port` without
  intercept/tproxy), so the dead directives were removed rather than left silently
  inert. Domain fronting through an allowlisted name on a shared CDN is therefore
  possible and undetected (see the known-gaps section).

No standards body prescribes a specific proxy. [CoSAI](https://www.coalitionforsecureai.org/)
(Coalition for Secure AI, under OASIS Open) describes the required properties in its
[agent sandboxing guidance](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/blob/main/blogs/sandbox-now.md):
OS-enforced isolation, allowlist egress that treats every permitted channel (including
the model API) as a possible exfiltration path, credentials injected by a proxy rather
than handed to the agent, loud logging of denials, and verifying the controls before each
run. For agents on a developer machine it names [nono](https://github.com/nolabs-ai/nono)
and [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) as the practical baseline. Both
add credential injection and L7 (method/path) rules, which this project does not do. On
stock WSL2, though, neither is a drop-in replacement:

- nono refuses proxy-filtered networking by default. WSL's 6.6 kernel lacks Landlock TCP
  rules, and WSL's init already holds the seccomp user-notify slot nono would fall back on.
- OpenShell's WSL2 support is experimental and requires Docker Desktop.

nono can still run *inside* this sandbox as an extra layer.

## Install (Ubuntu 24.04 on WSL2)

```sh
sudo apt install bubblewrap python3 python3-seccomp squid socat git curl
sudo apt install squid-openssl       # OpenSSL build of squid (replaces the stock gnutls
                                     # build); the proxy's TLS host hop is tested against it
sudo systemctl disable --now squid   # agent-sandbox starts its own Squid per session
# optional, for --backend gvisor (official apt repo):
curl -fsSL https://gvisor.dev/archive.key | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" | sudo tee /etc/apt/sources.list.d/gvisor.list
sudo apt update && sudo apt install runsc

./install.sh          # re-runnable; never overwrites files you edited (writes *.new)
tests/smoke.sh        # verifies every boundary on this machine
```

Host notes:

- **AppArmor (Ubuntu 24.04+):** Ubuntu restricts unprivileged user namespaces by default
  (`kernel.apparmor_restrict_unprivileged_userns=1`); its shipped AppArmor profile allows
  `bwrap`, so no extra profile is needed. On custom kernels or policies, make sure bwrap is
  permitted or it fails with "No permissions to create new namespace" — `agent-sandbox
  doctor` prints a note when the sysctl is set. WSL2 has no AppArmor at all.
- **Verifying Landlock on WSL2:** securityfs is not mounted there, so
  `/sys/kernel/security/lsm` does not exist. Use `agent-sandbox doctor` (it probes the
  Landlock syscall directly) or `dmesg | grep -i landlock` ("landlock: Up and running").
  Landlock can be turned off with `landlock = false` in the config (escape hatch for a
  kernel that errors during setup; the launcher otherwise fails closed).

The launcher runs on the system `/usr/bin/python3` (3.11+, for `tomllib`) so it sees
`python3-seccomp`. Every tool it runs (`bwrap`, `runsc`, `squid`, `socat`, `git`) is
looked up only in `/usr/sbin:/usr/bin:/sbin:/bin`, never on `PATH`, so a directory added
to `PATH` (by a shell rc file, a version manager, or a project's tooling) can't substitute
one. Install them from apt; a `runsc` copied to `/usr/local/bin` is not found. Keep
projects on the Linux filesystem (`~/src/...`), not `/mnt/c`.

## Guards: blocking tool calls when you forgot the sandbox

Each launch writes a random token to `/run/agent-sandbox/session/token` inside the sandbox
and exports it as `AGENT_SANDBOX_SESSION`. A guard allows a call only if the two match.
Outside the sandbox the file can't exist, because creating `/run/...` needs root.

| Agent | Mechanism | Installed to |
|---|---|---|
| Amp | System plugin, `tool.call` → `reject-and-continue` | `~/.config/amp/plugins/agent-sandbox-guard.ts` |
| OpenHands | User `PreToolUse` hook, exit 2 blocks with a reason shown to the model | `~/.openhands/hooks.json` |
| Mistral Vibe | User `pre_tool` hook (`strict = true`), returns `{"decision": "deny"}` | `~/.vibe/hooks.toml` |
| Aider, Codex | Launch shim refuses to start outside the sandbox | `~/.local/share/agent-sandbox/shims/{aider,codex}` (first on `PATH`) |
| OpenHands, Vibe | The same launch shim, as a backstop (see gaps) | `~/.local/share/agent-sandbox/shims/{openhands,vibe}` |

`install.sh` puts the shim directory on PATH in `~/.bashrc`, `~/.profile` and `~/.zshrc`
(where they exist). Non-interactive shells read no rc file, so the launch shim cannot cover
them — use the in-agent hooks (Amp, OpenHands, Vibe) where available.

Amp loads `~/.config/amp/plugins/` and `~/.config/amp/AGENTS.md` only on the machine where
they live. Orbs don't see them. Do **not** import the guard into your *personal* plugins:
those load everywhere, including orbs, where it would block every tool call.

Codex has its own inner OS sandbox (`bwrap`/Landlock on Linux), which cannot nest inside
`agent-sandbox` because seccomp denies nested namespaces. Run Codex inside `agent-sandbox`
with `--sandbox danger-full-access` (or `sandbox_mode = "danger-full-access"`) so
`agent-sandbox` is the outer boundary. Mistral Vibe's shared app-server tries to open a
Unix socket, fails with `EPERM`, and falls back automatically to its private stdio server.

## Guidance file (sample AGENTS.md)

[`templates/sandbox-guidance.md`](templates/sandbox-guidance.md) tells agents what the
sandbox allows, to stop when the guard blocks them, and to report blocked hosts instead
of working around the proxy. It isn't named `AGENTS.md` in this repo so that agents
working *on* this repo don't load it. `install.sh` places it at:

- Amp: `~/.config/amp/AGENTS.md`
- OpenHands: `~/.openhands/skills/agent-sandbox.md` (a user skill with no trigger is always active)
- Codex: `~/.codex/AGENTS.md`
- Mistral Vibe: `~/.vibe/AGENTS.md`
- Aider: `read: [~/.config/agent-sandbox/AGENTS.md]` in `~/.aider.conf.yml`
- Google Antigravity: launch shim `~/.local/share/agent-sandbox/shims/agy` — invoke it as
  `agy`; the `[network.agents]` key and the shim name must match the command basename
  (no hook API; the shim refuses to start it outside the sandbox)

## Configuration

On Linux, the launcher reads `AGENT_SANDBOX_CONFIG` if set, otherwise
`~/.config/agent-sandbox/config.toml`. If that file does not exist, it falls back to the
bundled `config/config.toml`. It does **not** merge configuration files or discover a
workspace's config. This file holds the backend, read-only and read-write paths, device
allowlist, environment pass-through, and network allowlist (global and per agent). Use
the [session report](#session-reports) to tune it. `landlock = false` (top-level, bwrap
backend only) disables the Landlock layer — an escape hatch for a kernel that errors
during setup; the launcher otherwise fails closed rather than run a degraded session.

Per-agent settings are keyed by the **basename of the command as you invoke it**: running
`agent-sandbox agy` selects `[network.agents] agy` and `[agent."agy"]`, and the launch
shim must be named `agy` too. Hosts, ports, env patterns and path lists **compose as a
union** — global list + per-agent table + per-project grant, deduplicated; TOML tables do
not override or inherit from each other (the deny list is the exception mechanism: it
wins). Ports are global across the allowlist: a port added for one host or project is open
on every allowlisted name. Environment pass-through is default-deny against the host
environment with shell
wildcards: only matched variables pass, plus the launcher's own session variables
(`HOME`, `PATH`, `*_PROXY`, `AGENT_SANDBOX_*`). A `[agent."<basename>"]` table accepts
three keys:

- `pass_env = [...]` — environment patterns for this agent only.
- `read_write = [...]` — extra writable paths for this agent only.
- `read_only = [...]` — extra read-only pins for this agent only.

The bundled default configs put each agent's **state directories in its own table**
(`~/.vibe` under `[agent."vibe"]`, `~/.codex` under `[agent."codex"]`, and so on) and
keep the global `read_write` empty, so a session mounts only the state of the agent it
runs: one agent cannot read another agent's credentials or tamper with its config, and a
plain shell (`agent-sandbox` with no command) gets none of these directories or
variables. **This is a behavior change from earlier versions**, which mounted every
agent's state directory in every session: run `agent-sandbox <agent>` per agent (the
launch shims do this for you) rather than starting a shell and running tools inside it.
Agent-specific environment variables (API keys) likewise moved from the global
`pass_env` into the per-agent tables. Pins inside an agent's `read_write` directory fail
closed at launch when the file does not exist yet on the host — create it by running the
tool once outside the sandbox. Inside:

- Only the project is writable: the nearest directory above the current one that has a
  `.git`. Outside a git repository the launcher refuses to start (run `git init` first), so
  starting it from an arbitrary directory such as `~/.ssh` never makes that directory
  writable. The repository must also be one of the `projects` directories in
  `config.toml` (default `~/src`) or inside one, which rules out repositories in places
  like `~/.config` (a dotfiles repository) or `~/Downloads`. Your home directory itself
  can't be listed. The launcher finds the root by looking for `.git` itself, not by asking git,
  because git follows repository settings such as `core.worktree` that the agent could
  have changed. `$HOME` is an empty tmpfs plus
  the listed paths. `/tmp` and `/var/tmp` are fresh per-session tmpfs mounts (mode 1777,
  RAM-backed). The host's temp files are invisible, and the sandbox's are discarded on
  exit. `TMPDIR` is not passed through. Read-only entries are mounted last and win, which keeps the guards,
  `config.toml`, and agent binaries immutable from inside.
- Nothing the host runs later is writable, because a write there would run outside the
  sandbox:
  - **The project's `.git` is read-only.** Git runs commands from a repository's config
    (`core.fsmonitor` runs on every `git status`, including your shell prompt's and your
    editor's) and from its hooks (`pre-push` runs when you push). Pinning only `config`
    and `hooks` isn't enough: a `.git/commondir` file, a renamed `.git`, or a new
    submodule each bring in a config the agent wrote. Agents can read history and diffs
    but can't commit, stage, or stash; you review and commit their changes. Aider's
    automatic commits are turned off inside (`AIDER_AUTO_COMMITS=false`).
  - **agent-sandbox's own directory is read-only** in case it lies inside the project.
  - **Package caches are sandbox-only.** Paths listed under `private` (by default
    `~/.cache/uv` and `~/.npm`) get their own persistent directory under
    `~/.cache/agent-sandbox/home` instead of the host's. The host runs code from these
    caches: uv hard-links cached files into every venv, and `npx` runs packages from
    `~/.npm/_npx`. Don't move them to `read_write`.
  - **Hard-linked files are copied first.** A venv that uv created on the host is
    hard-linked to uv's cache, and pnpm links `node_modules` to its store. A write to such a
    file inside would change the cache for every host venv, so the launcher replaces files
    with other hard links by copies before each session, in the project and in every
    per-project and per-agent read-write root (the report says how many). This walks those
    trees at every launch and the copies use disk space. Global `read_write` roots are not
    walked (see Known gaps). Setting `UV_LINK_MODE=copy` on the host avoids both.
- Environment variables are an allowlist. `GITHUB_TOKEN`, `AWS_*`, SSH agent sockets, and
  WSL interop (`/run/WSL`, `/mnt/c`, Windows `PATH` entries) are not passed through.
- Amp self-update is disabled (`AMP_SKIP_UPDATE_CHECK=1`) because its binary is mounted
  read-only. Update it outside the sandbox.

### Optional devices (bwrap only)

By default, bwrap creates an isolated `/dev` with basic devices; it does not expose host
GPU devices. To opt in on a WSL host where `/dev/dxg` already works, preserve your active
configuration and add the following **top-level** setting (before any `[network]` or
other table header), keeping or changing the existing backend setting rather than
duplicating it:

```toml
backend = "bwrap"
devices = ["/dev/dxg"]
```

Use the updated launcher on the host, then exit the old sandbox and start a fresh one
from an allowed project directory, for example `agent-sandbox --backend bwrap amp`.
If your Amp runner runs inside that sandbox, stop and relaunch it inside the fresh
sandbox yourself. Editing a config or restarting only a child process inside the old
sandbox cannot add the mount. Do not replace your active config with this snippet or
the bundled defaults: keep your projects, paths, environment and network settings.

Each entry must be an existing character or block device at an absolute canonical path,
with no symlinks, `~`, or `:`. Missing devices, regular files, directories and malformed
lists fail clearly. A device must not overlap `private`, `read_only`, or `read_write`
paths (including their ancestors and symlink aliases), or the launcher's built-in
read-only paths. Resolve the conflict explicitly; listing a device under `read_write`
is not a substitute, because ordinary binds are `nodev`. Nonempty device lists are
rejected by gVisor (including a `--backend gvisor` override) and Windows MXC.

The launcher uses exact-path `--dev-bind` mounts after creating the isolated `/dev` and
adds only those device paths to Landlock's writable allowlist. Its existing file rules
allow read/write and device ioctls where supported (ioctl restrictions require Landlock
ABI 5+); seccomp's denied ioctls stay denied. No directory-wide device bind or privileged
mode is used. Absent `devices` and `devices = []` preserve existing behavior.

**Device access expands the sandbox's host-driver attack surface.** Only allow devices
you trust agents to use; host permissions and driver restrictions still apply. This does
not install GPU drivers/libraries or guarantee GPU framework compatibility. Validate
your GPU workload in the fresh sandbox. `/usr/bin/python3 tests/devices.py` checks real
bwrap access to harmless `/dev/zero` and `/dev/pts/ptmx`, default isolation, and rejections;
it does not validate WSL GPU operation. `tests/smoke.sh` checks the other boundaries.

### Per-project grants and PostgreSQL forwards

Project-specific grants live in host `config.toml` under `[project."<path>"]` (matched
against the resolved git root), never inside a repository. A project block can grant extra
`read_only` (or `read_write`, with `.git` pinned read-only) paths, `pass_env` patterns,
`network.allow` / `network.ports`, and explicit `forwards`:

```toml
[project."~/src/billing-api"]
read_only = ["~/src/shared-schemas", "~/data/fixtures"]
pass_env = ["DATABASE_URL", "PG*"]

[[project."~/src/billing-api".forwards]]
listen = 5432                                       # 127.0.0.1:5432 inside the sandbox
target = "127.0.0.1:5432"                           # host-native or Docker -p 127.0.0.1:5432:5432

[[project."~/src/billing-api".forwards]]
listen = 5433
target = "unix:/var/run/postgresql/.s.PGSQL.5432"   # host or Docker bind-mounted socket

[[project."~/src/billing-api".forwards]]
listen = 5434
target = "db.staging.example.com:5432"              # external remote PostgreSQL
```

On Linux (`bwrap` and `gVisor`), each forward runs a host-side `socat` bridged over a
session Unix socket to `127.0.0.1:<listen>` inside the sandbox before `sandbox_init.py`
loads the `AF_UNIX` seccomp filter, and adds `<listen>` to Landlock's `tcp_connect_ports`.
The agent still cannot create Unix sockets or reach `/var/run/docker.sock`; connect over
TCP (`PGHOST=127.0.0.1 PGPORT=5432`). When forwarding to a host Unix socket, `socat`
connects under your host UID (satisfying PostgreSQL `peer` auth), so use a dedicated
least-privilege database role with password auth (`scram-sha-256`) rather than a superuser
role. On Windows, `forwards` adds direct TCP egress rules for remote or LAN targets in
`pinned` mode; host loopback and Unix sockets are Linux/WSL2-only on current Windows builds.

## Session reports

Nothing is written to the terminal while the agent runs. The relay inside the sandbox,
Squid, socat and runsc all log to files, and launcher notices are collected for the
report. That keeps interactive agents' displays intact. When the agent exits, a summary
is printed:

```
agent-sandbox: amp exited with code 0 after 42m10s (bwrap; Landlock ABI 3 enforced; ...)
  network: 4 hosts, 312 connections, 4.1 MB up / 88.0 MB down
  blocked: pypi.org:443 x3 (not in allowlist), localtest.me:443 x1 (resolves to a private, ...)
  project: 0 new commits, 7 files changed (1 added, 6 modified)
  suggestion: if these are expected, add "pypi.org" to [network.agents].amp in ~/.config/...
  report: ~/.local/state/agent-sandbox/reports/20261012-113234-amp.md
```

The full report (Markdown, JSON, and the raw Squid log) is written to
`$XDG_STATE_HOME/agent-sandbox/reports/`, which is never mounted into the sandbox, so the
agent can't edit it. `agent-sandbox report` prints the latest one. It contains:

- **Network:** every destination with connection counts, bytes up and down, and first
  and last use; every blocked attempt with its reason (not allowlisted, wrong port,
  plain HTTP, or resolves to a private address); and allowlist entries the session
  never used.
- **Project:** commits made during the session, and files whose content changed. Edits
  that predate the session are excluded, because each file's content is fingerprinted
  at start. No objects are written to `.git`.
- **Isolation:** backend, gVisor platform, Landlock status as applied inside the sandbox,
  and the seccomp mode.
- **Suggestions:** the exact hosts to add if the blocks were legitimate. The config is
  never edited automatically.

Not covered: the commands the agent ran, individual seccomp or Landlock denials (the
kernel only reports these to root-readable audit logs), changes to git-ignored files,
and writes to the agent's own state directories.

## Runner control socket warning

An Amp runner started inside agent-sandbox may report:

```text
Could not open the control socket at ~/.local/share/amp/runner/<runner-id>.sock;
amp runner dirs cannot reach this runner (Failed to listen at ...)
```

This is expected under the [Unix-socket restriction](#seccomp): the agent's seccomp filter
denies `socket(AF_UNIX)` before it can bind or listen, even in a writable directory.
Adding a `read_write` entry, changing permissions, or allowing a TCP port cannot fix that
denial. This is unrelated to GPU device passthrough.

The socket supports local `amp runner dirs add/remove/list` management. The warning
alone does not mean the runner's remote connection or work in its starting directory
failed. If you only need that project, leave the restriction in place. To work in another
project, start a separate sandboxed runner from that allowed repository with a distinct
runner ID. Amp's directory selection does not grant filesystem access: this sandbox
still only makes its launch project and explicitly configured paths writable.

There is no per-socket authorization option here. Removing the Unix-socket filter would
also allow access to other reachable host sockets, not just the runner's control socket.
A narrowly authorized exception would need additional enforcement: the current seccomp
filter cannot inspect the pathname passed to `bind()` or `connect()`. Do not disable that
boundary merely to silence the warning. See [Amp's runner documentation](https://ampcode.com/docs/cli/runners)
for what the directory-management commands do.

## Troubleshooting gVisor

When runsc crashes, it reports only `urpc method "containerManager.StartRoot" failed: EOF`.
agent-sandbox keeps runsc's logs. On failure it prints the `FATAL`/`panic` lines and saves
the logs, plus the OCI spec with env values redacted, to
`~/.cache/agent-sandbox/runsc-failure-*`. `--verbose` adds runsc's debug output and a
syscall trace. Those logs contain environment values such as API keys, so redact them
before sharing.

To tell a runsc problem on this machine apart from a problem with agent-sandbox's spec:

```sh
runsc --rootless --network=none do echo ok                    # default platform (systrap)
runsc --rootless --network=none --platform=ptrace do echo ok  # fallback platform
```

### gVisor on WSL2

On WSL2, gVisor's default `systrap` platform panics with `failed to create a syscall
thread`, which runsc reports as `StartRoot ... EOF`. systrap installs a seccomp filter with a
user-notification listener in every sandboxed process. WSL's init already holds such a
listener, so the kernel answers EBUSY. runsc's own capability probe doesn't catch this,
because it passes a NULL filter and gets EFAULT before the kernel checks for a listener.

`gvisor_platform = "auto"` (the default) probes for this and uses `ptrace` instead.
`agent-sandbox doctor` shows the choice. If your `config.toml` came from an older install
and still says `"systrap"`, the launcher stops with an explanation; change it to `"auto"`.

ptrace costs a lot of speed. Measured in an orb: 100k `stat` calls took 0.15 s on the
host and under bwrap, 0.44 s under gVisor systrap, and 6.8 s under gVisor ptrace. gVisor
also lists ptrace as unsupported and slated for removal. The alternative on WSL2 is
`"kvm"`, which needs nested virtualization (`nestedVirtualization=true` in `.wslconfig`)
and is untested here. For day-to-day work on WSL2, use the `bwrap` backend. Use gVisor
when host-kernel isolation matters more than speed.

## Known gaps

- **The guards catch forgetting, not a hostile repo.** Amp gives a project's
  `.amp/plugins/agent-sandbox-guard.ts` precedence over the system plugin of the same
  name. A project's `.openhands/hooks.json` *replaces* the user-level one. A repository
  can therefore disable the in-agent guard; the OpenHands launch shim still applies.
  Review new repos' `.amp/` and `.openhands/` directories.
- The launcher refuses to start when a configured `read_only` path does not exist yet but
  sits inside a read-write directory: missing pins are otherwise skipped, and the agent
  could create the file inside the sandbox for the host tool to load later (hooks, MCP
  servers, guard plugins). Agent-state directories (`~/.vibe`, `~/.codex`, `~/.openhands`,
  `~/.config/amp`) are read-write **for the agent that owns them** (per-agent tables in the
  default config), so any of the running tool's config or extensibility paths that are NOT
  listed in that agent's `read_only` — e.g. `~/.vibe/skills`, `~/.codex/skills`,
  `~/.openhands/settings.json` — can be created or modified by the agent and loaded by the
  host tool later. Pin what you use, in the agent's own table.
- **Hard-link unsharing does not walk global `read_write` roots.** A file there that the
  host already hard-linked elsewhere stays linked, and a write inside would change the
  other link's content too; keep global `read_write` empty (the default) or accept this.
  The agent cannot create new cross-links itself on the bwrap backend: the kernel refuses
  hard links across mount points even when they bind the same filesystem (`linkat` returns
  EXDEV; every grant is its own mount — verified on kernel 6.6), so read-only pins nested
  inside read-write roots cannot be bypassed with hard links created during a session.
- An empty allowlist starts no proxy at all (both platforms): nothing could pass it, so
  Squid, its TLS material and the in-sandbox relay are skipped and the report says the
  network was not logged. Blocked-attempt logging therefore needs at least one allowlisted
  host.
- **Single-user machine assumption.** The loopback proxies are unauthenticated: on Linux,
  Squid's loopback port requires no client certificate from the bridge, and on Windows the
  AllowlistProxy has no authentication and no connection limit. Any other local process —
  or user, on a multi-user host — can connect through them to reach allowlisted hosts and
  pollute the session logs. This project does not claim multi-user or enterprise-grade
  isolation; run it on a machine where you are the only user.
- **Git repositories the agent creates inside the project are still untrusted.** Git
  runs a repository's config in whatever directory you run it, so `cd`-ing into a
  directory the agent made into a repository (or a bare repository) runs its
  `core.fsmonitor` from your shell prompt, and editors that scan subfolders for
  repositories do the same. Your `git status` in the project also runs inside each
  submodule, whose `.git` file is in the writable tree. The launcher's own git calls skip
  submodules. To close these on the host, set `git config --global diff.ignoreSubmodules all`
  and `git config --global safe.bareRepository explicit`, and treat new nested `.git`
  directories as you would an untrusted clone.
- Configs installed before `private` and `projects` existed still list `~/.cache/uv` and
  `~/.npm` under `read_write`, and have no `projects` list, so the launcher refuses every
  directory. `install.sh` keeps your edited config and writes the new one to
  `config.toml.new`; move those two entries to `private` and add `projects`.
- Allowlisted hosts are still exfiltration channels (for example `raw.githubusercontent.com`).
  The agent can also read the credentials it needs to run.
- Squid checks the `CONNECT` hostname, not the TLS SNI inside the tunnel, so domain
  fronting through an allowlisted name on a shared CDN is *possible and undetected*
  (the `ssl_bump peek` that used to detect it never fired on this TLS host hop and was
  removed; enforcement via `bump` would require a CA trusted by every agent's TLS
  stack). Plain `CONNECT` hostname checks also don't see the HTTP `Host` header.
- The pre-seccomp proxy relays run as the same UID as the agent. They are pure Python and
  never exec, with `PR_SET_DUMPABLE=0`, which makes `/proc/<pid>/mem` and `pidfd_getfd`
  require `CAP_SYS_PTRACE` even when yama `ptrace_scope` is 0 (an exec'd process cannot be
  protected this way — execve resets the flag); seccomp additionally denies
  `ptrace`/`process_vm_*`/`pidfd_getfd`. On gVisor the same protection depends on the Sentry
  honoring `PR_SET_DUMPABLE`; `agent-sandbox doctor` still checks yama `ptrace_scope` >= 1.
- Only HTTPS via `CONNECT` passes. Plain HTTP, SSH (`git@`), and other ports fail by
  design.
- gVisor reports every seccomp denial as EPERM (it ignores `errnoRet`), so `clone3` is
  not filtered there. A `clone3` deny would break thread creation, because glibc only
  falls back to `clone` on ENOSYS.
- Under gVisor you are `root` inside (rootless runsc maps your UID to 0). File I/O is
  slower, and the sandbox has no `/dev/tty` name (`tty` prints "not a tty", but raw-mode
  terminal input and window size work).
- Landlock ABI 1 kernels (WSL 5.15) can't allow cross-directory renames, so Landlock is
  skipped there with a warning. bubblewrap still applies.

Tested in an Amp orb (Debian 12, kernel 6.1, Landlock ABI 2, bubblewrap 0.8, Squid 5.7,
libseccomp 2.5.4, runsc release-20261005.0): every check in `tests/smoke.sh` passed, and
removing the seccomp filters makes the seccomp probes fail. This kernel has no x32
support, so the x32 probe can't fail here; the compiled BPF does contain libseccomp's
x32 guard. Real Amp CLI calls worked
through the proxy on both backends, and the OpenHands SDK's real `HookManager` blocked
outside and allowed inside. On a WSL2 machine (kernel 6.6.87.2), the bwrap backend
passed and gVisor systrap crashed as described above. The orb reproduces that crash by
holding a seccomp listener the way WSL's init does, and the full suite passes there with
the automatic ptrace fallback. Run `tests/smoke.sh` on your machine to confirm.

## Future directions

Collected from hardening checklists written for other designs (notably Envoy-based agent
sandboxes); each item notes why it is or is not in this project. Host prerequisites such
as AppArmor and WSL2 Landlock verification live in the install notes above.

- **Envoy vs Squid.** This project uses Squid + socat, not Envoy. Envoy's Dynamic Forward
  Proxy and RBAC/route model have no direct equivalent; the `dstdomain`/`dstdom_regex` ACLs
  plus the explicit deny list cover the same allowlist goals. If Envoy is ever adopted,
  keep the invariants that matter: UDS-only bridge into the sandbox, default-deny,
  unprivileged proxy, structured access logs.
- **`bwrap --new-session`: deliberately not used.** It calls setsid(), detaching the
  sandbox from the terminal's session — Ctrl-C would no longer reach interactive agents
  (the launcher relies on that today). TIOCSTI is already denied by the seccomp policy,
  and kernels >= 6.2 disable TIOCSTI by default (`CONFIG_LEGACY_TIOCSTI=n`), so the
  marginal gain is ~zero. The smoke test probes TIOCSTI on a real tty.
- **Landlock ABI roadmap.** Current code handles up to ABI 6 (IPC scoping) and caps
  `handled_fs` at 16 bits. Newer ABIs worth adopting when kernels ship them: ABI 9
  `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` (restrict pathname UNIX-socket connects — grant it
  only on the session directory; a small extension to `apply_landlock`), ABI 10 UDP
  bind/connect rules, ABI 12 capability and namespace permission rules. Also worth fixing:
  assert a maximum known ABI so a future right bit fails closed instead of silently open.
- **Proxy/sandbox lifecycle coupling.** Implemented as an in-launcher watchdog:
  `wait_for_child` polls Squid and its socat bridge while the agent runs and kills the
  agent if either exits mid-session — fail-closed process termination, not just
  fail-closed egress. Forward bridges are deliberately not watched (losing one only
  removes that grant). A `systemd --user` scope remains the alternative on hosts that
  have systemd; WSL2 often lacks it, which is why the watchdog lives in the launcher.
- **CLI-specific caps.** Vibe's `outside_workdir = "deny"`, `--max-turns`, `--max-price`
  and equivalents for other CLIs are user-side config (`~/.vibe/config.toml` etc.), not
  launcher-enforced; the guard hooks already deny all tool calls outside the sandbox.
  Per-agent grants exist as `[agent."<basename>"]` tables with `pass_env`, `read_write`
  and `read_only` keys (union with the global lists and per-project grants; see
  Configuration).
- **Domain fronting.** Neither detected nor enforced: SNI/Host matching inside the tunnel
  remains unenforced (see the known gaps above).
- **Per-project private caches.** The `private` store (`~/.cache/agent-sandbox/home`) is
  shared by all projects, so one project's session can poison a cache that another
  project's session later uses. Per-project stores keyed by the resolved git root would
  stop that; not implemented — the mount must stay at the same path inside while the
  backing directory becomes project-dependent.

## Windows

`bin\agent-sandbox.cmd` runs the same agents natively on Windows 11, in a
[Microsoft Execution Containers](https://github.com/microsoft/mxc) (MXC) ProcessContainer.
No administrator rights, no WSL, and no system changes are needed.

```
agent-sandbox amp            # or: aider, openhands, or no argument for a sandboxed cmd.exe
agent-sandbox doctor         # what this Windows build supports
agent-sandbox report         # the latest session report
```

### Install (Windows 11 24H2 or later)

Needs Python 3.11+ (python.org or Microsoft Store), Git and Node.js. Then:

```
powershell -ExecutionPolicy Bypass -File install.ps1   # re-runnable; never overwrites files you edited
python tests\smoke-windows.py                         # verifies every boundary on this machine
```

`install.ps1` installs MXC's `wxc-exec.exe` (from the `@microsoft/mxc-sdk` npm package) into
`~\.local\share\agent-sandbox\mxc`, copies the config, guard, guidance and launch shims to
the same places as on Linux, and puts the shims first and `~\.local\bin` on your user PATH.
The npm install is pinned by a lockfile with integrity hashes (`config/mxc/`); a
`-MxcVersion` override installs without that pinning.

**The Amp guard applies to every Amp process on the machine that runs outside the sandbox,
including Amp runners that execute remote threads on this PC.** Start those through
`agent-sandbox amp` too, or don't install the guard.

### How it works

MXC picks the `base-container` tier (Windows' Process Security Environment) and the
launcher refuses anything weaker, so your files' ACLs are never changed. `wxc-exec`
passes your console straight to the agent: TUIs get a real ConPTY with raw input, the
window size and resize events.

- **Filesystem.** Git and Node canonicalize paths, which needs read access to every folder
  above a granted path. A container can only get that by a read-only grant on the drive
  root, and on current builds that grant reaches the whole drive. So the launcher also
  denies every entry beside the way down to each granted path: what stays visible is
  Windows, the granted paths, and the names in the folders above them. Links are not
  denied themselves (MXC would deny their target); an access through a link is checked
  where it lands. The project is read-write. `%TEMP%` and `%LOCALAPPDATA%` are the
  container's own per-run folders, deleted on exit.
- **Network.** Two modes, set by `[network] mode` or `--network`:
  - `proxy` (default) gives the container one route: an allowlist proxy in the launcher on
    a random loopback port. It applies Squid's rules in the same order (CONNECT only,
    allowed ports, name check before any DNS lookup, no private addresses) and writes the
    same log format, so the report is the same as on Linux. This needs MXC's identity-less
    loopback proxy, which current Windows builds don't have yet; the launcher then refuses
    to start and says so.
  - `pinned` needs no proxy: the container firewall allows only the addresses the
    allowlisted names resolve to at launch. It is weaker: wildcards can't be pinned (list
    exact names), any site served from an allowed address (CDNs) is reachable, and
    connections are not logged.
- **Environment.** An allowlist, as on Linux, plus what Windows programs need to start
  (`SystemRoot`, `PATH`, `USERPROFILE`, ...).
- **Guards.** The session token file is read-only inside and writable outside; the Amp
  plugin and the `aider`/`openhands` launch shims check both the token and that.
- **Reports.** Same format and location (`~\.local\state\agent-sandbox\reports`) as on
  Linux. The session's private files (policy, logs) and the reports are denied inside.

### Windows gaps

- No seccomp equivalent: the container limits objects (files, network, UI), not system calls.
- On builds without `enumeratePaths`, the names (not contents) of files beside the way down
  to a granted path are listable, and entries created there during a session are readable.
  Denied paths still answer existence/metadata queries (`if exist` succeeds on them); only
  data access is blocked, so a probe must attempt a read or write, not an existence check.
  Files held open without sharing (`NTUSER.DAT`, `pagefile.sys`) can't be denied: they are
  skipped at launch, and if one is unlocked mid-session it becomes readable through the
  drive-root read-only grant (the policy is fixed at launch).
- Inside, the system DNS resolver answers any name once the container has network access,
  so DNS can carry data out. Linux has no DNS inside.
- Writes to the rest of `%USERPROFILE%` fail instead of landing in a scratch home.
- OpenHands' `PreToolUse` hook is a POSIX shell command, so on Windows only the launch shim
  guards OpenHands. Mistral Vibe's `pre_tool` hook is a POSIX shell command too, so on
  Windows only the launch shim guards Vibe; `install.ps1` does not install `hooks.toml`.
- The launch shims live on the **User** PATH, which Windows merges after the System PATH: a
  machine-wide install of a guarded agent shadows its shim and the guard never runs.
  `install.ps1` warns when it detects this.
- Arguments reach `.cmd` agents through `cmd.exe /c`, which expands `%VAR%` even inside
  double quotes (cmd.exe has no command-line escaping for `%`): avoid `%` in arguments to
  shim-based agents.
- After a Ctrl-C in a cooked-mode program (a shell, not a TUI), `cmd.exe` asks "Terminate
  batch job (Y/N)?" when the session ends. Either answer is fine.
- Microsoft Store Python redirects writes under `AppData`, so all agent-sandbox state lives
  under `~\.local`, never `AppData`.
- Package caches are sandbox-only: the launcher sets `UV_CACHE_DIR` and `npm_config_cache`
  to `~/.local/state/agent-sandbox/cache` and never grants the host's uv/npm caches (host uv
  hardlinks cached files into your venvs; npx executes from the npm cache — a shared cache
  lets the agent plant code the host runs later). If your config still lists
  `%LOCALAPPDATA%/uv/cache` or `%LOCALAPPDATA%/npm-cache` under `read_write`, remove those
  entries.
- When MXC 1.0.0 fails to create a container, it leaves an empty
  `%LOCALAPPDATA%\Packages\sandbox.{guid}` folder behind. Successful runs leave nothing.
- Proxy mode's loopback ingress relies on MXC/WFP scoping the container to the proxy port
  only; the AllowlistProxy itself has no authentication and no connection limit (see Known
  gaps — single-user machine assumption). `agent-sandbox doctor` reports whether your
  build supports the loopback proxy; `tests\smoke-windows.py` exercises the proxy's rules
  but does not yet probe that other loopback ports stay unreachable from inside.

Tested on Windows 11 Home 26H2 build 26300.9457 with MXC 1.0.0 (`base-container` tier, no
loopback proxy support): every check in `tests\smoke-windows.py` passed in `pinned` mode,
the proxy's rules passed on the host, and real `amp threads list` calls and the Amp TUI
worked inside. Proxy mode could not run inside on this build.
