"""agent-sandbox for Windows: run a coding agent (or a shell) in a Microsoft Execution
Containers (MXC) ProcessContainer whose only network route is an allowlist proxy on the host.

  agent-sandbox [--network proxy|pinned] [--verbose] [--] [COMMAND [ARGS...]]
  agent-sandbox doctor    report what this machine supports
  agent-sandbox report    print the latest session report

Nothing is written to the terminal while the sandboxed program runs; a summary of the
session (network activity, blocked hosts, project changes, suggestions) is printed when
it exits and saved under ~/.local/state/agent-sandbox/reports.
"""

import fnmatch
import ipaddress
import json
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "libexec"))
import report  # noqa: E402
from allowlist_proxy import AllowlistProxy, is_private  # noqa: E402

HOME = str(Path.home())
LOCALAPPDATA = os.environ.get("LOCALAPPDATA") or os.path.join(HOME, "AppData", "Local")
# Not under AppData: Microsoft Store Python silently redirects writes there into its own
# package folder, where wxc-exec (a normal process) would not find the session files.
STATE = Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "agent-sandbox"
DATA = Path(os.environ.get("XDG_DATA_HOME") or "~/.local/share").expanduser() / "agent-sandbox"
# Sandbox-only package caches (under STATE so a redirected XDG_STATE_HOME keeps tests
# hermetic). Host uv hardlinks cached files into venvs and npx executes from the npm cache,
# so the host caches are never granted read-write; sandbox_env points UV_CACHE_DIR and
# npm_config_cache here instead.
CACHE = STATE / "cache"
USER_CONFIG = Path(os.path.expandvars(os.environ.get("AGENT_SANDBOX_CONFIG", "~/.config/agent-sandbox/config.toml"))).expanduser()
SHELLS = {"cmd", "powershell", "pwsh", "bash", "sh"}
# The container always starts from this environment (MXC uses process.env verbatim), plus
# pass_env matches and the session variables. Windows replaces TEMP, TMP and LOCALAPPDATA
# with the container's own per-run directory, which is deleted when it exits; TEMP and TMP
# must be present for that to happen.
WINDOWS_ENV = (
    "SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT", "PATH", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
    "APPDATA", "LOCALAPPDATA", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles",
    "CommonProgramFiles(x86)", "CommonProgramW6432", "PUBLIC", "ALLUSERSPROFILE", "OS", "USERNAME", "USERDOMAIN",
    "COMPUTERNAME", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
)


def die(message: str) -> None:
    sys.exit(f"agent-sandbox: {message}")


def inside_sandbox() -> bool:
    """Same test as the guards: the session token matches and its file is not writable."""
    token, path = os.environ.get("AGENT_SANDBOX_SESSION"), os.environ.get("AGENT_SANDBOX_TOKEN_FILE")
    if not token or not path:
        return False
    try:
        if Path(path).read_text().strip() != token:
            return False
        open(path, "r+").close()
        return False
    except OSError:
        return os.path.exists(path)


def load_config() -> dict:
    path = USER_CONFIG if USER_CONFIG.exists() else ROOT / "config" / "config.windows.toml"
    return tomllib.loads(path.read_text(encoding="utf-8-sig"))  # Windows editors may add a BOM


def expand(path: str) -> str:
    return os.path.abspath(os.path.expanduser(os.path.expandvars(path)))


def existing(paths: list[str]) -> list[str]:
    return [p for p in map(expand, paths) if os.path.exists(p)]


def wxc_exec(config: dict) -> Path:
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x64"
    candidates = [config.get("wxc_exec"), os.environ.get("MXC_BIN_DIR") and os.path.join(os.environ["MXC_BIN_DIR"], "wxc-exec.exe"),
                  str(DATA / "mxc" / "node_modules" / "@microsoft" / "mxc-sdk" / "bin" / arch / "wxc-exec.exe")]
    for c in candidates:
        if c and os.path.isfile(expand(c)):
            return Path(expand(c))
    die("MXC (wxc-exec.exe) is not installed; run install.ps1 or set wxc_exec in " + str(USER_CONFIG))


def probe(wxc: Path, config_file: Path | None = None) -> dict:
    args = [str(wxc), "--probe"] + (["--config", str(config_file)] if config_file else [])
    result = subprocess.run(args, capture_output=True, text=True)
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"error": (result.stdout + result.stderr).strip() or "wxc-exec --probe produced no output"}


def _is_junction_path(path: str) -> bool:
    """Path-based junction check for entries given as strings (git_metadata_dirs): the
    reparse tag IO_REPARSE_TAG_MOUNT_POINT, which os.path.islink() does not report."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    # FILE_ATTRIBUTE_REPARSE_POINT = 0x400; the attributes exist on Windows since 3.5/3.8.
    return bool(getattr(st, "st_file_attributes", 0) & 0x400) and getattr(st, "st_reparse_tag", 0) == 0xA0000003


def _gitdir_target(entry: str) -> str | None:
    """Where a .git FILE points (worktrees, submodules): the parsed gitdir: path, resolved
    against the .git file's directory. None for a real .git directory or an unparseable file."""
    if not os.path.isfile(entry) or os.path.islink(entry):
        return None
    try:
        with open(entry, "r", errors="replace") as f:
            line = f.readline(4096)
    except OSError:
        return None
    if not line.startswith("gitdir:"):
        return None
    target = line[len("gitdir:"):].strip()
    if not target:
        return None
    if not os.path.isabs(target):
        target = os.path.join(os.path.dirname(entry), target)
    return os.path.normpath(target)


def _git_pointer_file(gitdir: str, name: str) -> str | None:
    """Path stored in a single-line git metadata pointer file (commondir, gitdir), resolved
    against gitdir. None if missing, a link/junction, or unparseable."""
    entry = os.path.join(gitdir, name)
    if not os.path.isfile(entry) or os.path.islink(entry) or _is_junction_path(entry):
        return None
    try:
        with open(entry, "r", errors="replace") as f:
            line = f.readline(4096)
    except OSError:
        return None
    target = line.strip()
    if not target:
        return None
    if not os.path.isabs(target):
        target = os.path.join(gitdir, target)
    return os.path.normpath(target)


def _commondir_target(gitdir: str) -> str | None:
    """Where a worktree's commondir file points (the common git dir), resolved against the
    gitdir. None if there is no commondir file, it is a link/junction, or unparseable."""
    return _git_pointer_file(gitdir, "commondir")


def git_metadata_dirs(roots: list[str]) -> list[str]:
    """Pinned .git entries for read-write roots. A symlinked or junctioned .git is refused:
    the read-only grant follows the link, but the target stays writable at its real path
    inside the read-write tree, so pinning the link would not pin the metadata. A .git FILE
    (worktree, submodule) is only a pointer: its gitdir: target is pinned too when it
    resolves inside one of the read-write roots — outside them it is not mounted at all,
    and pinning it would only widen what the sandbox can read. A gitdir: target that does
    not exist yet but would resolve inside a writable root is refused: the agent could
    create it in one session and host git would read it in the next. The same applies to
    a worktree's commondir target."""
    out = []
    real_roots = [os.path.realpath(r) for r in roots]
    for p in roots:
        entry = os.path.join(p, ".git")
        if os.path.islink(entry) or _is_junction_path(entry):
            die(f"{entry} is a link; a linked .git leaves its target writable inside the sandbox "
                "(the read-only grant follows the link, but the target stays reachable at its real path). "
                "Replace it with a real .git directory or file.")
        if not os.path.lexists(entry):
            continue
        out.append(entry)
        target = _gitdir_target(entry)
        if target:
            resolved = os.path.realpath(target)
            if within(resolved, real_roots):
                if os.path.lexists(target):
                    out.append(resolved)
                    # A worktree's gitdir contains a commondir file pointing back to the common
                    # git dir; pin that target too when it sits inside a writable root.
                    common = _commondir_target(resolved)
                    if common:
                        common_resolved = os.path.realpath(common)
                        if within(common_resolved, real_roots):
                            if os.path.lexists(common):
                                out.append(common_resolved)
                            else:
                                die(f"{entry} -> {target} has a commondir pointing to {common} which does not "
                                    "exist yet but would be inside a writable root; create it on the host first.")
                else:
                    die(f"{entry} points to {target} which does not exist yet but would resolve inside a "
                        "writable root; the agent could create it inside the sandbox and host git would read "
                        "it later. Create the gitdir on the host first, or move it outside the writable tree.")
    return out


def creatable_pins(configured_ro: list[str], rw_roots: list[str]) -> list[tuple[str, str]]:
    """(path, rw_root) pairs: configured read-only paths that do not exist yet but sit inside
    a read-write root. existing() skips missing pins, so the agent could create them inside
    and the host tool would load them later (hooks, MCP servers, guard plugins). The check
    uses the lexical path with os.path.exists (which follows symlinks, like existing()): a
    dangling symlink at the pinned path is flagged too — the link itself sits in the
    writable root and can be replaced — while the resolved path is also tested, so a pin
    reaching the root through a symlinked parent is still caught."""
    out = []
    roots = [os.path.normcase(os.path.realpath(r)) for r in rw_roots]
    for raw in configured_ro:
        if not isinstance(raw, str):
            continue
        lexical = os.path.normcase(os.path.abspath(expand(raw)))
        if os.path.exists(lexical):
            continue
        resolved = os.path.normcase(os.path.realpath(lexical))
        for r in roots:
            if any(p == r or p.startswith(r.rstrip(os.sep) + os.sep) for p in (lexical, resolved)):
                out.append((lexical, r))
                break
    return out


def project_root(projects: list[str]) -> str:
    """The nearest directory with a .git entry, found by walking the filesystem. Not
    `git rev-parse`: git follows repository-controlled settings (core.worktree, GIT_DIR),
    which would let a tampered repository choose what becomes writable on the next launch,
    and running git at launch would execute its configured commands (core.fsmonitor) on the
    host. Outside a git repository the launcher refuses, so starting it from an arbitrary
    directory (~\\.ssh, ~\\Documents) never makes that directory writable. The root must also
    be inside one of the configured `projects` directories, which rules out repositories in
    places like ~/.config (a dotfiles repository)."""
    cwd = os.path.realpath(os.getcwd())
    root = next((d for d in (cwd, *map(str, Path(cwd).parents)) if os.path.lexists(os.path.join(d, ".git"))), None)
    if root is None:
        die(f"{cwd} is not inside a git repository; only a repository's root can be made writable "
            "(run `git init` in the project directory first)")
    git_metadata_dirs([root])  # refuses a symlinked .git
    root = os.path.realpath(root)
    norm, home = os.path.normcase(root), os.path.normcase(os.path.realpath(HOME))
    if os.path.dirname(root) == root or norm == home or home.startswith(norm + os.sep):
        die(f"refusing to expose {root} read-write; run from inside a project directory")
    allowed = [os.path.realpath(expand(p)) for p in projects]
    for parent in allowed:
        if within(home, [parent]):
            die(f"projects entry {parent} contains your home directory; list the directories that hold your projects, e.g. ~/src")
    if not within(root, allowed):
        listed = ", ".join(allowed) or "none"
        die(f"{root} is not inside a projects directory (listed: {listed}); move it there or add its parent "
            f"to projects in {USER_CONFIG}")
    return root


def git_candidates() -> list[str]:
    """Fixed install locations of Git for Windows, for host-side tool resolution."""
    out = []
    for var, sub in (("ProgramFiles", r"Git\cmd\git.exe"), ("ProgramFiles(x86)", r"Git\cmd\git.exe"),
                     ("LocalAppData", r"Programs\Git\cmd\git.exe")):
        base = os.environ.get(var)
        if base:
            out.append(os.path.join(base, sub))
    return out


def find_git(config: dict) -> str | None:
    """Absolute path to git for host-side reporting, from trusted locations only. Never a
    bare name: CreateProcess (and shutil.which) search the current directory — the project —
    before PATH on Windows, so a git.exe planted by a sandboxed process would run on the
    host. None if not found: the session still runs, the report just skips git tracking."""
    for c in [config.get("git"), os.environ.get("AGENT_SANDBOX_GIT"), *git_candidates()]:
        if c and os.path.isfile(expand(c)):
            return expand(c)
    return None


def worktree_context(project: str, projects: list[str]) -> tuple[str | None, list[str]]:
    """When project is a git worktree (.git is a file), verify the worktree <-> main repo
    link in both directions and ensure both share a configured projects directory. Returns
    (main_repo, [resolved_gitdir, resolved_common]) to pin read-only and inherit [project]
    grants from, or (None, []) for a normal .git directory."""
    entry = os.path.join(project, ".git")
    if not os.path.isfile(entry):
        return None, []
    target = _gitdir_target(entry)
    if target is None:
        die(f"{entry} is a .git file without a valid gitdir: pointer")
    if os.path.islink(target) or _is_junction_path(target) or not os.path.isdir(target):
        die(f"{entry} points to {target} which is missing, a link, or not a directory")
    resolved_gitdir = os.path.realpath(target)
    common = _commondir_target(resolved_gitdir)
    if common is None or os.path.islink(common) or _is_junction_path(common) or not os.path.isdir(common):
        die(f"{entry} -> {resolved_gitdir} has a missing or invalid commondir; "
            "refusing to launch from an unverified worktree or submodule")
    resolved_common = os.path.realpath(common)
    back = _git_pointer_file(resolved_gitdir, "gitdir")
    if back is None or os.path.normcase(os.path.realpath(back)) != os.path.normcase(os.path.realpath(entry)):
        die(f"{entry} -> {resolved_gitdir} is not registered back to {entry} in "
            f"{os.path.join(resolved_gitdir, 'gitdir')}; refusing unverified worktree")
    main_repo = os.path.dirname(resolved_common) if os.path.basename(resolved_common) == ".git" else resolved_common
    allowed = [os.path.realpath(expand(p)) for p in projects]
    if not any(within(project, [a]) and within(main_repo, [a]) for a in allowed):
        die(f"worktree {project} and its main repository {main_repo} do not share a configured "
            f"projects directory in {USER_CONFIG}; refusing to expose external git metadata")
    return main_repo, [resolved_gitdir, resolved_common]


def project_grant(config: dict, project: str, fallback: str | None = None) -> dict:
    """Per-project overrides from [project."<path>"] in host config.toml (exact project-root
    match, falling back to the main repository for a verified worktree)."""
    grants = config.get("project", {})
    if not isinstance(grants, dict):
        die("[project] in config.toml must be a table of project paths")
    for candidate in (project, fallback) if fallback else (project,):
        target = os.path.normcase(candidate)
        for raw_path, grant in grants.items():
            if os.path.normcase(os.path.realpath(expand(raw_path))) == target:
                if not isinstance(grant, dict):
                    die(f"[project.{raw_path!r}] must be a table")
                return grant
    return {}


def within(path: str, roots: list[str]) -> bool:
    path = os.path.normcase(path)
    return any(path == r or path.startswith(r.rstrip(os.sep) + os.sep) for r in map(os.path.normcase, roots))


def path_list(value, what: str) -> list[str]:
    """Validates a config path list (read_write/read_only) into a list of strings."""
    if not isinstance(value, list) or any(not isinstance(p, str) for p in value):
        die(f"{what} must be an array of path strings")
    return value


def host_key(host: str) -> str:
    """Comparison key for allow/deny conflict detection: DNS names are case-insensitive
    and a trailing dot names the same host."""
    return host.lower().rstrip(".")


def validate_hosts(hosts: list[str], what: str) -> None:
    """Host entries must be plain DNS names or '*.name' wildcards. They are written into
    proxy ACL files and regexes, so anything that could inject a line or change the match
    meaning — whitespace, control characters, schemes, ports, a bare leading dot, a trailing
    dot (the same host would match different ACL layers) — is refused at load rather than
    silently misparsed."""
    for h in hosts:
        if (not isinstance(h, str) or not h or h != h.strip()
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in h)
                or "/" in h or ":" in h or h.startswith(".") or h.endswith(".") or h in ("*", "*.")):
            die(f"invalid host {h!r} in {what} (expected 'name' or '*.name', without a trailing dot)")


def agent_list(agent_grant: dict, key: str, agent: str) -> list[str]:
    """One array-of-strings key (pass_env/read_write/read_only) from the per-agent table."""
    value = agent_grant.get(key, [])
    if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
        die(f"[agent.{agent!r}] {key} must be an array of strings")
    return value


AGENT_KEYS = frozenset({"pass_env", "read_write", "read_only"})


def filesystem_policy(read_write: list[str], read_only: list[str]) -> tuple[list[str], list[str]]:
    """Read-only drive roots plus deniedPaths for everything next to the way down to a grant.

    Tools canonicalize paths (git's getcwd, Node's realpath), which needs read access to
    every ancestor of a granted path, starting at the drive root. A BaseContainer on builds
    without enumeratePaths can only get that through a read-only grant on the drive root,
    and that grant reaches everything below it. So every entry beside an ancestor is denied:
    what remains readable is the ancestors themselves and the granted trees.
    """
    granted = read_write + read_only
    ancestors = set()
    for path in granted:
        parent = os.path.dirname(path)
        while parent not in ancestors:
            ancestors.add(parent)
            if os.path.dirname(parent) == parent:
                break
            parent = os.path.dirname(parent)
    # The container's own profile (TEMP, LOCALAPPDATA) is created at launch under
    # Packages and must stay reachable: %TEMP%/%LOCALAPPDATA% are the container's
    # per-run folders. Keep the whole way down from the drive root, not just Packages
    # itself — with no granted path under AppData\Local, Local would be denied as an
    # entry beside the way down, taking the container's own profile with it (this
    # broke Amp's startup mkdir of %LOCALAPPDATA%\amp when the host uv/npm cache
    # grants were removed from the config). Existing package folders are still denied
    # below; this run's folder is created after this list is built, so it never is.
    profile = os.path.join(LOCALAPPDATA, "Packages")
    while True:
        ancestors.add(profile)
        parent = os.path.dirname(profile)
        if parent == profile:
            break
        profile = parent
    keep = {os.path.normcase(p) for p in ancestors | set(granted)}
    denied = []
    for parent in sorted(ancestors):
        if within(parent, granted) or not os.path.isdir(parent):
            continue
        try:
            entries = list(os.scandir(parent))
        except OSError as e:
            die(f"cannot list {parent} to build the filesystem policy: {e}")
        denied += [e.path for e in entries if os.path.normcase(e.path) not in keep and deniable(e)]
    roots = sorted({os.path.splitdrive(p)[0] + os.sep for p in granted})
    return roots, denied


def _is_junction(entry: os.DirEntry) -> bool:
    """DirEntry.is_junction() exists only on Python 3.12+; on 3.11 fall back to the
    reparse tag (IO_REPARSE_TAG_MOUNT_POINT), which is what is_junction() checks."""
    is_junction = getattr(entry, "is_junction", None)
    if is_junction is not None:
        return is_junction()
    try:
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return False
    # FILE_ATTRIBUTE_REPARSE_POINT = 0x400; st_file_attributes/st_reparse_tag exist on
    # Windows since Python 3.5/3.8.
    return bool(st.st_file_attributes & 0x400) and st.st_reparse_tag == 0xA0000003


def deniable(entry: os.DirEntry) -> bool:
    """Links are skipped: MXC applies a deny to the link's target, so denying the legacy
    junction "C:\\Documents and Settings" would deny C:\\Users. An access through a link is
    checked against wherever the target is, which this policy already covers.
    MXC also refuses to create the container if a denied file is held open without sharing
    (pagefile.sys, NTUSER.DAT, temp files in use), so those are skipped — but the policy is
    fixed at launch: if such a file is unlocked mid-session it becomes readable through the
    drive-root read-only grant (see the README's Windows gaps)."""
    if entry.is_symlink() or _is_junction(entry):
        return False
    if entry.is_dir():
        return True
    try:
        os.close(os.open(entry.path, os.O_RDONLY))
        return True
    except OSError:
        return False


def sandbox_env(pass_env: list[str], token: str, token_file: str, proxy_url: str | None) -> list[str]:
    patterns = [p.upper() for p in pass_env]
    env = {k: os.environ[k] for k in WINDOWS_ENV if k in os.environ}
    env.update({k: v for k, v in os.environ.items() if any(fnmatch.fnmatchcase(k.upper(), p) for p in patterns)})
    env.update({
        "AGENT_SANDBOX_SESSION": token,
        "AGENT_SANDBOX_TOKEN_FILE": token_file,
        "AGENT_SANDBOX_BACKEND": "mxc",
        "AMP_SKIP_UPDATE_CHECK": "1",  # the Amp binary is read-only inside
        # The project's .git is read-only inside; Aider would otherwise fail to commit after
        # every edit (same as the Linux launcher).
        "AIDER_AUTO_COMMITS": "false",
        "AIDER_DIRTY_COMMITS": "false",
        # Package caches are sandbox-only (see CACHE): the host uv/npm caches are not granted.
        "UV_CACHE_DIR": str(CACHE / "uv"),
        "npm_config_cache": str(CACHE / "npm"),
        "NPM_CONFIG_CACHE": str(CACHE / "npm"),
    })
    if proxy_url:
        env.update({"HTTPS_PROXY": proxy_url, "HTTP_PROXY": proxy_url, "ALL_PROXY": proxy_url,
                    "NO_PROXY": "localhost,127.0.0.1,::1", "NODE_USE_ENV_PROXY": "1"})
    return [f"{k}={v}" for k, v in env.items()]


def pinned_rules(hosts: list[str], ports: list[int], notes: list[str], deny: list[str] = ()) -> list[dict]:
    """Per-container firewall rules for the addresses the allowlisted names have right now."""
    cidrs = []
    for host in hosts:
        if report.host_allowed(host, deny):
            notes.append(f"pinned network mode skipped {host!r}: on the deny list")
            continue
        if host.startswith("*."):
            notes.append(f"pinned network mode cannot allow wildcard {host!r}; list the exact names instead")
            continue
        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
        except OSError as e:
            notes.append(f"pinned network mode could not resolve {host}: {e}")
            continue
        for a in sorted(addresses):
            if is_private(a):
                notes.append(f"pinned network mode skipped {host} -> {a} (private address)")
            else:
                cidrs.append({"cidr": f"{a}/{128 if ':' in a else 32}"})
    if not cidrs:
        return []
    return [{"to": cidrs, "ports": [{"protocol": "tcp", "port": p} for p in ports]}]


def forward_rules(raw: list, mode: str, notes: list[str]) -> tuple[list[dict], list[str]]:
    """Explicit TCP forward rules for Windows pinned mode (private/LAN IPs allowed; loopback and Unix sockets noted)."""
    rules, active = [], []
    for entry in raw:
        if not isinstance(entry, dict):
            die("each forwards entry must be a table with target")
        target = entry.get("target")
        if not isinstance(target, str) or not target:
            die(f"invalid forward target {target!r}")
        if target.startswith("unix:"):
            notes.append(f"forward {target}: Unix socket targets are not supported on Windows")
            continue
        host, sep, port_s = target.rpartition(":")
        host = host.strip("[]")
        if not sep or not host or not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            die(f"invalid forward target {target!r} (expected 'host:port')")
        port = int(port_s)
        if host.lower() == "localhost":
            notes.append(f"forward {target}: host loopback is not reachable from MXC containers on current Windows builds; use a remote/LAN IP or WSL2")
            continue
        if mode != "pinned":
            notes.append(f'forward {target}: direct TCP forwards require [network] mode = "pinned" on Windows')
            continue
        try:
            addresses = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        except OSError as e:
            notes.append(f"forward {target}: could not resolve {host}: {e}")
            continue
        cidrs = []
        for a in sorted(addresses):
            ip = ipaddress.ip_address(a.split("%", 1)[0])
            if ip.is_loopback:
                notes.append(f"forward {target}: skipped {a} (host loopback is not reachable from MXC containers)")
            elif ip.is_unspecified or ip.is_multicast or ip.is_reserved:
                notes.append(f"forward {target}: skipped {a} (not a unicast destination)")
            else:
                cidrs.append({"cidr": f"{a}/{128 if ':' in a else 32}"})
        if cidrs:
            rules.append({"to": cidrs, "ports": [{"protocol": "tcp", "port": port}]})
            active.append(target)
    return rules, active


def _crt_quote(arg: str) -> str:
    """Quote one argument for the MS C runtime parser, always inside double quotes:
    backslashes before a quote are doubled and the quote is backslash-escaped, and
    trailing backslashes are doubled before the closing quote."""
    out, backslashes = ['"'], 0
    for c in arg:
        if c == "\\":
            backslashes += 1
            continue
        if c == '"':
            out.append("\\" * (2 * backslashes + 1) + '"')
        else:
            out.append("\\" * backslashes + c)
        backslashes = 0
    out.append("\\" * (2 * backslashes) + '"')
    return "".join(out)


def command_line(cmd: list[str], cwd: str) -> str:
    exe = shutil.which(cmd[0])
    if not exe:
        die(f"command not found: {cmd[0]}")
    # shutil.which searches the current directory before PATH on Windows: a binary planted
    # in the project by an earlier sandboxed session would run inside the container with
    # this agent's environment and network allowlist. Refuse one resolved from the cwd.
    if os.path.normcase(os.path.realpath(os.path.dirname(exe) or os.curdir)) == os.path.normcase(os.path.realpath(cwd)):
        die(f"refusing to run {exe}: it resolves inside the current directory, which the project "
            "lets a sandboxed session write (the current directory is searched before PATH)")
    if exe.lower().endswith((".cmd", ".bat")):
        # cmd.exe re-parses the line with its own rules, which list2cmdline's CRT quoting
        # does not satisfy: &, |, ^, <, >, (, ) split commands even inside CRT quotes.
        # Quote every argument (those metacharacters are literal inside cmd's double
        # quotes) and disable delayed expansion (/v:off) so !VAR! stays literal. The single
        # outer pair is what /s strips (the first and last quote), leaving the CRT-quoted
        # line intact; a doubled pair would survive as ""..."" and invert cmd's quote
        # state, putting arguments back outside quotes. % cannot be escaped on a /c line:
        # %VAR% expands even inside quotes (cmd.exe has no command-line escaping for it),
        # so arguments containing % reach the agent expanded — see the README's Windows
        # gaps. Embedded double quotes remain best-effort: cmd has no reliable escaping.
        line = " ".join(_crt_quote(a) for a in [exe, *cmd[1:]])
        return f'cmd.exe /d /v:off /s /c "{line}"'
    return subprocess.list2cmdline([exe, *cmd[1:]])


def start_failure(log: Path) -> list[str]:
    """wxc-exec returns the workload's exit code, or its own when it could not start one."""
    try:
        text = log.read_text(errors="replace")
    except OSError:
        return ["wxc-exec wrote no log"]
    if '"event":"mxc.ProcessExited"' in text:
        return []
    return [line.strip() for line in text.splitlines() if "error" in line.lower()][-10:] or ["no process was started"]


def run(argv: list[str]) -> int:
    mode_override, verbose = None, False
    while argv and argv[0].startswith("-"):
        opt = argv.pop(0)
        if opt == "--":
            break
        if opt == "--network" and argv:
            mode_override = argv.pop(0)
        elif opt.startswith("--network="):
            mode_override = opt.split("=", 1)[1]
        elif opt in ("-v", "--verbose"):
            verbose = True
        else:
            die(f"unknown option {opt}\n{__doc__}")
    if inside_sandbox():
        die("already inside a sandbox session")

    config = load_config()
    if config.get("devices", []):
        die('devices are supported only with the Linux backend = "bwrap", not Windows MXC')
    wxc = wxc_exec(config)
    cmd = argv or [os.environ.get("COMSPEC", "cmd.exe")]
    agent = Path(cmd[0]).stem.lower()
    projects = config.get("projects", [])
    if not isinstance(projects, list) or any(not isinstance(p, str) for p in projects):
        die("projects in config.toml must be an array of directory strings")
    project = project_root(projects)
    main_repo, wt_git_ro = worktree_context(project, projects)
    report.GIT = find_git(config)  # host-side git for the report, trusted locations only
    grant = project_grant(config, project, main_repo)
    agents_cfg = config.get("agent", {})
    if not isinstance(agents_cfg, dict):
        die("[agent] in config.toml must be a table of per-agent tables, keyed by command basename")
    agent_grant = agents_cfg.get(agent, {})
    if not isinstance(agent_grant, dict):
        die(f"[agent.{agent!r}] in config.toml must be a table")
    network = config.get("network", {})
    grant_net = grant.get("network", {})
    mode = mode_override or network.get("mode", "proxy")
    if mode not in ("proxy", "pinned"):
        die(f"unknown network mode {mode!r} (proxy or pinned)")
    hosts = list(dict.fromkeys(network.get("allow", []) + network.get("agents", {}).get(agent, []) + grant_net.get("allow", [])))
    ports = list(dict.fromkeys(network.get("ports", [443]) + grant_net.get("ports", [])))
    for what, value in (("[network] deny", network.get("deny", [])), ("project network deny", grant_net.get("deny", []))):
        if not isinstance(value, list) or any(not isinstance(h, str) for h in value):
            die(f"{what} must be an array of host strings")
    deny = list(dict.fromkeys(network.get("deny", []) + grant_net.get("deny", [])))
    validate_hosts(hosts, "[network] allow")
    validate_hosts(deny, "[network] deny")
    conflict = sorted({h for h in hosts if any(host_key(h) == host_key(d) for d in deny)})
    if conflict:
        die(f"host(s) {', '.join(conflict)} appear in both allow and deny; remove them from one list "
            "(deny is meant for exceptions to wildcards, and it wins)")
    notes = []  # go into the exit report: anything printed now would be wiped or garbled by a TUI
    unknown_agent_keys = sorted(set(agent_grant) - AGENT_KEYS)
    if unknown_agent_keys:
        notes.append(f"unknown key(s) in [agent.{agent!r}] ignored: {', '.join(unknown_agent_keys)}"
                     f" (known: {', '.join(sorted(AGENT_KEYS))})")
    if deny:
        notes.append("deny list: " + ", ".join(deny))
    if agent not in SHELLS and agent not in network.get("agents", {}):
        notes.append(f"no [network.agents] entry for {agent!r}; only [network].allow was reachable")
    fwd_rules, active_forwards = forward_rules(config.get("forwards", []) + grant.get("forwards", []), mode, notes)
    if active_forwards:
        notes.append("forwards: " + ", ".join(active_forwards))

    cwd = os.path.realpath(os.getcwd())
    commandline = command_line(cmd, cwd)
    # The token is the only session file visible inside. The private files (policy with the
    # environment, logs) of this and of later sessions live under sessions/, which exists
    # before the policy is built and is therefore denied, like reports/.
    for name in ("sessions", "tokens", "reports"):
        (STATE / name).mkdir(parents=True, exist_ok=True)
    remove_stale_sessions()
    session = Path(tempfile.mkdtemp(prefix="s-", dir=STATE / "sessions"))
    lock = open(session / "lock", "w")  # held open while this session runs
    pub = STATE / "tokens" / session.name
    pub.mkdir()
    token = secrets.token_hex(16)
    (pub / "token").write_text(token + "\n")

    grant_rw = existing(path_list(grant.get("read_write", []), "project read_write"))
    grant_ro = existing(path_list(grant.get("read_only", []), "project read_only"))
    # Per-agent tables scope state directories to the agent that owns them, as on Linux: a
    # session only sees the read_write/read_only paths of the agent it runs (plus the global
    # and per-project lists), so one agent cannot read another agent's credentials, and a
    # plain shell gets none of them.
    agent_rw = existing(agent_list(agent_grant, "read_write", agent))
    agent_ro = existing(agent_list(agent_grant, "read_only", agent))
    for what, value in (("pass_env", config.get("pass_env", [])),
                        ("project pass_env", grant.get("pass_env", []))):
        if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
            die(f"{what} must be an array of strings")
    # Union composition, like hosts and paths: global + project grant + per-agent table;
    # default-deny against the host environment with wildcards, launcher session variables
    # always added.
    pass_env = list(dict.fromkeys(
        config.get("pass_env", []) + grant.get("pass_env", []) + agent_list(agent_grant, "pass_env", agent)))
    config_rw = [p for p in existing(path_list(config.get("read_write", []), "read_write")) + grant_rw + agent_rw
                 if not within(p, [project])]
    read_write = config_rw + [project]
    # Sandbox-only package caches: UV_CACHE_DIR / npm_config_cache (set in sandbox_env) point
    # here, and the host uv/npm caches are never granted read-write.
    (CACHE / "uv").mkdir(parents=True, exist_ok=True)
    (CACHE / "npm").mkdir(parents=True, exist_ok=True)
    read_write.append(str(CACHE))
    # Things the host executes or trusts later stay read-only, as on Linux: the git metadata
    # (a tampered .git/config would run core.fsmonitor & friends when the host launcher runs
    # git for the report), agent-sandbox itself, and its config. A read-only path inside a
    # read-write one wins (see config.windows.toml and the smoke test). A symlinked .git is
    # refused (see git_metadata_dirs).
    git_ro = list(dict.fromkeys(git_metadata_dirs([project] + grant_rw + config_rw + agent_rw) + wt_git_ro))
    read_only = (existing(path_list(config.get("read_only", []), "read_only")) + grant_ro + agent_ro + git_ro
                 + [os.environ.get("SystemRoot", r"C:\Windows"), str(pub), str(ROOT)]
                 + existing([str(USER_CONFIG)]))
    # Fail closed on configured read-only paths that do not exist yet inside a read-write
    # root: existing() would skip the pin and the agent could create the file inside.
    missing = creatable_pins(list(path_list(config.get("read_only", []), "read_only"))
                             + list(path_list(grant.get("read_only", []), "project read_only"))
                             + agent_list(agent_grant, "read_only", agent)
                             + [str(USER_CONFIG)], read_write)
    if missing:
        die("configured read-only path(s) do not exist yet but are inside a read-write directory, so the "
            "agent could create them inside the sandbox (missing pins are skipped):\n"
            + "\n".join(f"  {p}  (inside read-write {r})" for p, r in missing)
            + f"\nFix by creating the file or directory on the host (run the tool once outside the sandbox "
              f"so it generates valid config), or by removing just those entries from read_only in {USER_CONFIG}. "
              "Do NOT move the parent directory into read_only to silence this: tools need to write state "
              "there (Amp chmods ~/.config/amp at startup; Codex and Vibe write auth and state), and a "
              "read-only parent makes them fail with EROFS.")
    proxy, code, started = None, None, time.time()
    log = session / "wxc-exec.log"
    access_log = session / "access.log"  # None below: no proxy sees the traffic
    try:
        roots, denied = filesystem_policy(read_write, read_only)
        git_start = report.git_snapshot(project)
        proxy_url = None
        if not hosts and not fwd_rules:
            net = {"egress": {"default": "deny"}, "ingress": {"default": "deny", "hostLoopback": "deny"}}
            net_summary = "no network (empty allowlist)"
        elif mode == "proxy":
            proxy = AllowlistProxy(hosts, ports, access_log, deny)
            proxy_url = f"http://127.0.0.1:{proxy.start()}"
            # MXC's identity-less loopback proxy: WFP lets the container reach only this
            # address and port, and points its WinHTTP proxy and *_PROXY variables at it.
            net = {"egress": {"default": "deny"}, "ingress": {"default": "allow", "hostLoopback": "allow"}}
            net_summary = f"allowlist proxy at {proxy_url} (direct egress blocked)"
        else:
            access_log = None
            rules = pinned_rules(hosts, ports, notes, deny) + fwd_rules
            net = {"egress": {"default": "deny", **({"allow": rules} if rules else {})},
                   "ingress": {"default": "deny", "hostLoopback": "deny"}}
            net_summary = f"pinned: the container firewall allows {sum(len(r['to']) for r in rules)} addresses resolved at launch"
            notes.append("pinned network mode: any site served from an allowed address was reachable")
        policy = {
            "version": "1.0.0",
            "containerId": f"agent-sandbox-{session.name}",
            "containment": "processcontainer",
            "process": {"commandLine": commandline, "cwd": cwd, "inheritDefaultEnv": False,
                        "env": sandbox_env(pass_env, token, str(pub / "token"), proxy_url)},
            "filesystem": {"readwritePaths": read_write, "readonlyPaths": roots + read_only, "deniedPaths": denied},
            "fallback": {"allowDaclMutation": False},  # never fall back to changing ACLs on your files
            "ui": {"disable": False},  # many executables need user32 to initialise
            "network": net,
        }
        if proxy_url:
            policy["runtimeConfig"] = {"networkProxy": proxy_url}
        config_file = session / "policy.json"
        config_file.write_text(json.dumps(policy, indent=1))
        support = probe(wxc, config_file)
        if support.get("error"):
            hint = ""
            if mode == "proxy" and "hostLoopback" in str(support["error"]):
                hint = ("\n  This Windows build cannot give a container a loopback proxy. Update Windows, or set "
                        '[network] mode = "pinned" (weaker: see README) in ' + str(USER_CONFIG))
            die(f"MXC rejected the sandbox policy: {support['error']}{hint}")
        if support.get("tier") != "base-container":
            die(f"MXC would use the {support.get('tier')!r} tier; agent-sandbox needs base-container (Windows 11 24H2 or later)")
        if verbose:
            print(f"agent-sandbox: tier={support['tier']} project={project} network={net_summary} denied={len(denied)} paths", file=sys.stderr)
        child = subprocess.Popen([str(wxc), "--log-file", str(log), *(["--debug"] if verbose else []), str(config_file)],
                                 creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        while True:
            try:
                code = child.wait()
                break
            except KeyboardInterrupt:
                continue  # Ctrl-C reaches the sandboxed process too; wait for it to exit
        failure = start_failure(log)
        if failure:
            code = None
            print("agent-sandbox: MXC did not start the sandbox:", *(f"  {line}" for line in failure), sep="\n", file=sys.stderr)
            return 126
        return code
    finally:
        if proxy:
            proxy.stop()
        if code is not None:
            isolation = {
                "containment": "MXC ProcessContainer (base-container tier)",
                "filesystem": (f"project read-write, {len(read_write) - 1} more read-write and {len(read_only)} read-only grants, "
                               f"{len(denied)} denied paths"),
                "network": net_summary,
            }
            if grant:
                parts = []
                if grant_ro:
                    parts.append(f"{len(grant_ro)} read-only")
                if grant_rw:
                    parts.append(f"{len(grant_rw)} read-write")
                if grant.get("pass_env"):
                    parts.append(f"env {', '.join(grant['pass_env'])}")
                if grant_net.get("allow"):
                    parts.append(f"hosts {', '.join(grant_net['allow'])}")
                if parts:
                    isolation["project grants"] = "; ".join(parts)
            if agent_rw or agent_ro or agent_grant.get("pass_env"):
                parts = []
                if agent_ro:
                    parts.append(f"{len(agent_ro)} read-only")
                if agent_rw:
                    parts.append(f"{len(agent_rw)} read-write")
                if agent_grant.get("pass_env"):
                    parts.append(f"env {', '.join(agent_grant['pass_env'])}")
                if parts:
                    isolation[f"agent grants [{agent}]"] = "; ".join(parts)
            if active_forwards:
                isolation["forwards"] = ", ".join(active_forwards)
            try:
                r = report.build(
                    agent=agent, command=cmd, backend="mxc", platform=None, project=project, started=started,
                    exit_code=code, allow=hosts, ports=ports, deny=deny,
                    isolation=isolation,
                    config_path=USER_CONFIG, access_log=access_log, git_start=git_start, notes=notes)
                path = report.save(r, access_log)
                print("\n".join(report.summary(r, path)), file=sys.stderr)
            except Exception as e:  # a reporting bug must not hide the agent's exit code
                print(f"agent-sandbox: could not write the session report: {e!r}", file=sys.stderr)
        lock.close()
        shutil.rmtree(session, ignore_errors=True)
        shutil.rmtree(pub, ignore_errors=True)


def remove_stale_sessions() -> None:
    """Sessions whose launcher was killed (for example by closing the terminal window) leave
    their policy, which holds the passed-through environment. A running session holds its
    lock file open, and Windows refuses to delete an open file."""
    for session in (STATE / "sessions").iterdir():
        try:
            (session / "lock").unlink(missing_ok=True)
        except OSError:
            continue  # still running
        shutil.rmtree(session, ignore_errors=True)
        shutil.rmtree(STATE / "tokens" / session.name, ignore_errors=True)


def doctor() -> int:
    def row(name: str, ok: bool, detail: str) -> None:
        print(f"{'ok ' if ok else 'NO '} {name:<26} {detail}")

    build = sys.getwindowsversion()
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            ubr = winreg.QueryValueEx(key, "UBR")[0]
    except OSError:
        ubr = "?"
    row("windows", build.build >= 26100, f"build {build.build}.{ubr}")
    row("python", sys.version_info >= (3, 11), sys.version.split()[0])
    try:
        config = load_config()
    except (OSError, tomllib.TOMLDecodeError) as e:
        row("config", False, f"{USER_CONFIG}: {e}")
        return 1
    git = find_git(config)
    row("git", bool(git), git or f"not found in trusted locations (needed for the report); set `git` in {USER_CONFIG}")
    try:
        wxc = wxc_exec(config)
    except SystemExit:
        row("mxc (wxc-exec)", False, "not installed: run install.ps1")
        return 1
    # Absolute path: a bare "powershell" resolves against the current directory first.
    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    # The path travels through the environment, not string interpolation: a ' in the path
    # would otherwise break out of the single-quoted PowerShell literal.
    env = dict(os.environ, AGENT_SANDBOX_WXC=str(wxc))
    version = subprocess.run([powershell, "-NoProfile", "-Command",
                              "(Get-Item $env:AGENT_SANDBOX_WXC).VersionInfo.ProductVersion"],
                             capture_output=True, text=True, env=env).stdout.strip()
    row("mxc (wxc-exec)", True, f"{version}  {wxc}")
    p = probe(wxc)
    facts = p.get("probes", {})
    row("isolation tier", p.get("tier") == "base-container", str(p.get("tier", p.get("error"))))
    loopback = facts.get("baseContainerSupportsIdentitylessLoopbackProxy", facts.get("baseContainerSupportsIngressHostLoopbackAllow", False))
    row("loopback proxy (network)", loopback, "supported" if loopback else 'not on this build: use [network] mode = "pinned" or update Windows')
    row("deny paths", facts.get("baseContainerSupportsDenyPaths", False), "required for the filesystem policy")
    print(f"    note: enumeratePaths {'supported' if facts.get('baseContainerSupportsEnumeratePaths') else 'not supported'}; "
          "the drive root is granted read-only with everything beside the granted paths denied")
    return 0


def main() -> int:
    if os.name != "nt":
        die("this is the Windows launcher; on Linux run bin/agent-sandbox")
    argv = sys.argv[1:]
    if argv[:1] == ["doctor"]:
        return doctor()
    if argv[:1] == ["report"]:
        path = report.latest()
        if not path:
            die(f"no reports yet in {report.REPORTS}")
        print(f"{path}\n\n{path.read_text(encoding='utf-8')}")
        return 0
    if argv[:1] in (["-h"], ["--help"], ["help"]):
        print(__doc__)
        return 0
    return run(argv)


if __name__ == "__main__":
    sys.exit(main())
