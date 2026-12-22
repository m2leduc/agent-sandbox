"""Session report, built on the host after the sandbox exits.

Sources the agent cannot tamper with: Squid's access log (every connection attempt), the
project's git state before and after, the sandbox's own status (backend, Landlock). The
report is saved under $XDG_STATE_HOME/agent-sandbox/reports, which is not mounted inside.
"""

import hashlib
import json
import re
import shlex
import shutil
import os
import stat
import subprocess
import time
from pathlib import Path

if os.name == "nt":  # sandbox_init is Linux-only
    def _trusted_git() -> str | None:
        """Absolute path to git from fixed install locations only. Never a bare name and never
        shutil.which: on Windows both CreateProcess and shutil.which search the current
        directory (the project) before PATH, so a git.exe planted by a sandboxed process in an
        earlier session would run on the host at the next launch. The Windows launcher
        overrides GIT with its own resolution, which also honours the `git` config setting."""
        candidates = [os.environ.get("AGENT_SANDBOX_GIT")]
        for var, sub in (("ProgramFiles", r"Git\cmd\git.exe"), ("ProgramFiles(x86)", r"Git\cmd\git.exe"),
                         ("LocalAppData", r"Programs\Git\cmd\git.exe")):
            base = os.environ.get(var)
            if base:
                candidates.append(os.path.join(base, sub))
        return next((c for c in candidates if c and os.path.isfile(c)), None)

    GIT = _trusted_git()
else:
    from sandbox_init import SYSTEM_PATH

    GIT = shutil.which("git", path=SYSTEM_PATH) or "/usr/bin/git"  # never a git found on PATH

# Config-driven commands a tampered repository would otherwise execute on the host when the
# launcher runs git for the report: core.fsmonitor runs on `git status`, diff.external on
# `git diff`. (Primary protection is that .git is read-only inside the sandbox; these are
# defense in depth.)
GIT_SAFE_ARGS = ["-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
                 "-c", "diff.external=", "-c", "core.hooksPath=" + os.devnull]

REPORTS = Path(os.environ.get("XDG_STATE_HOME") or "~/.local/state").expanduser() / "agent-sandbox" / "reports"

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _clean(s: str) -> str:
    """Replaces control characters (ESC/OSC terminal sequences, C1 controls, newlines) in
    values that originated inside the sandbox — proxy log fields, git paths, commit
    subjects — before they reach the host terminal or a Markdown report. The raw access
    log kept beside the report preserves the original bytes."""
    return _CTRL.sub("?", s)


def host_allowed(host: str, patterns: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host.endswith(p[1:].lower()) if p.startswith("*.") else host == p.lower() for p in patterns)


# ---------------------------------------------------------------- project changes (git)

def _git(project: str, *args: str, stdin: str | None = None) -> str:
    if not GIT:
        raise RuntimeError("git not found in a trusted location; set AGENT_SANDBOX_GIT or the `git` config setting")
    return subprocess.run([GIT, "-C", project, *GIT_SAFE_ARGS, *args], input=stdin, capture_output=True, text=True).stdout


def _dirty(project: str) -> list[str]:
    # Not into submodules: the agent can repoint a submodule's .git file at a repository it
    # wrote, and git would run that repository's config (core.fsmonitor) here, on the host.
    out = _git(project, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--ignore-submodules=all")
    return [entry[3:] for entry in out.split("\0") if entry]


def _blob_id(path: Path) -> str:
    """Git blob id of a worktree path, computed locally as sha1("blob <len>\\0" + content).
    Symlinks hash their target text, matching what git stores in the tree — git hash-object
    follows the link and hashes the target's content, which never matches the tree entry.
    Regular files are streamed in chunks, never read whole. Special files (FIFOs, sockets,
    devices) are never opened — a FIFO would block forever — and get a type tag instead, so
    a tracked file replaced by one reports as modified rather than deleted."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        data = os.fsencode(os.readlink(path))
        return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    if not stat.S_ISREG(st.st_mode):
        return f"special:{stat.S_IFMT(st.st_mode):o}"
    digest = hashlib.sha1(b"blob " + str(st.st_size).encode() + b"\0")
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _hashes(project: str, paths: list[str]) -> dict[str, str | None]:
    """Content id of each worktree path, computed without invoking git: a tampered repository
    must not get its clean filters executed on the host, and git hash-object --stdin-paths
    cannot represent filenames containing newlines. Compared consistently before and after,
    so the ids only need to match git's tree entries, which _blob_id does."""
    out = {}
    for p in paths:
        full = Path(project) / p
        try:
            out[p] = _blob_id(full) if os.path.lexists(full) else None
        except OSError:
            out[p] = None
    return out


def git_snapshot(project: str) -> dict | None:
    if not GIT:
        return None
    if subprocess.run([GIT, "-C", project, *GIT_SAFE_ARGS, "rev-parse", "--git-dir"], capture_output=True).returncode:
        return None
    head = _git(project, "rev-parse", "-q", "--verify", "HEAD").strip() or None
    return {"head": head, "dirty": _hashes(project, _dirty(project))}


def git_changes(project: str, start: dict | None, limit: int = 200) -> dict | None:
    """Files whose content differs from session start (pre-existing edits are not counted)
    and commits made during the session."""
    if not start:
        return None
    head = _git(project, "rev-parse", "-q", "--verify", "HEAD").strip() or None
    candidates = set(start["dirty"]) | set(_dirty(project))
    commits = []
    if head and head != start["head"]:
        rng = f"{start['head']}..{head}" if start["head"] else head
        commits = [_clean(c) for c in _git(project, "log", "--format=%h %s", rng).splitlines()]
        if start["head"]:
            candidates |= set(_git(project, "diff", "--name-only", "--no-renames", "-z", start["head"], head).split("\0")) - {""}
    candidates = sorted(candidates)
    base = {}
    if start["head"] and candidates:
        for line in _git(project, "ls-tree", "-r", "-z", start["head"], "--", *candidates).split("\0"):
            if line:
                meta, path = line.split("\t", 1)
                base[path] = meta.split()[2]
    before = {p: start["dirty"][p] if p in start["dirty"] else base.get(p) for p in candidates}
    after = _hashes(project, candidates)
    files = []
    for p in candidates:
        if before[p] != after[p]:
            files.append({"path": _clean(p), "change": "added" if before[p] is None else "deleted" if after[p] is None else "modified"})
    return {"commits": commits, "files": files[:limit], "files_total": len(files)}


# ---------------------------------------------------------------- network (Squid log)

def network_activity(access_log: Path, allow: list[str], ports: list[int], deny: list[str] = ()) -> dict:
    """Parses the agentsandbox logformat: epoch duration_ms status method url bytes_up bytes_down.
    Fields that originated inside the sandbox are stripped of control characters before they
    are rendered anywhere; malformed lines are skipped and counted, not fatal."""
    hosts, denied = {}, {}
    malformed = 0
    try:
        lines = access_log.read_text(errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            f = line.split()
            if len(f) < 7:
                malformed += 1  # a real log line always has 7 fields
                continue
            if f[3] == "-":  # connections without a request (readiness probe)
                continue
            ts, status, method, target = float(f[0]), f[2], _clean(f[3]), _clean(f[4])
            if status.startswith("TCP_DENIED/"):
                host, _, port = target.rpartition(":")
                if method != "CONNECT":
                    why = "plain HTTP; only HTTPS via CONNECT is allowed"
                elif not port.isdigit() or int(port) not in ports:
                    why = f"port {port} not allowed"
                elif host_allowed(host, deny):
                    why = "on the deny list ([network].deny)"
                elif host_allowed(host, allow):
                    why = "resolves to a private, loopback or link-local address"
                else:
                    why = "not in allowlist"
                d = denied.setdefault(target, {"target": target, "host": host if method == "CONNECT" else None, "reason": why, "count": 0, "first": ts})
                d["count"] += 1
            elif method == "CONNECT":
                h = hosts.setdefault(target, {"target": target, "connections": 0, "bytes_up": 0, "bytes_down": 0,
                                             "first": ts, "last": ts})
                h["connections"] += 1
                h["bytes_up"] += int(f[5]) if f[5].isdigit() else 0
                h["bytes_down"] += int(f[6]) if f[6].isdigit() else 0
                h["last"] = ts
        except (ValueError, IndexError):
            malformed += 1  # a corrupted line must not lose the whole report
    used = [t.rpartition(":")[0] for t in hosts]
    unused = [p for p in allow if not any(host_allowed(h, [p]) for h in used)]
    return {"hosts": sorted(hosts.values(), key=lambda h: -h["connections"]),
            "denied": sorted(denied.values(), key=lambda d: -d["count"]),
            "unused_allowlist": unused,
            "malformed": malformed}


# ---------------------------------------------------------------- assembling and rendering

def build(*, agent, command, backend, platform, project, started, exit_code, isolation, allow, ports,
          config_path, access_log: Path | None, git_start, notes, deny=()) -> dict:
    """access_log is None when no proxy saw the traffic (Windows pinned network mode)."""
    ended = time.time()
    net = network_activity(access_log, allow, ports, deny) if access_log else None
    suggestions = []
    missing = sorted({d["host"] for d in net["denied"] if d["reason"] == "not in allowlist" and d["host"]}) if net else []
    if missing:
        listed = ", ".join(f'"{h}"' for h in missing)
        suggestions.append(f"if these are expected, add {listed} to [network.agents].{agent} in {config_path}")
    return {
        "agent": agent, "command": command, "backend": backend, "platform": platform, "project": project,
        "started": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(started)),
        "duration_s": round(ended - started), "exit_code": exit_code, "isolation": isolation,
        "allowlist": allow, "ports": ports, "network": net, "deny": list(deny),
        "project_changes": git_changes(project, git_start), "notes": notes, "suggestions": suggestions,
    }


def _size(n: int) -> str:
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _duration(s: int) -> str:
    return f"{s // 3600}h{s // 60 % 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s"


def summary(r: dict, path: Path | None) -> list[str]:
    net, iso = r["network"], r["isolation"]
    where = r["backend"] + (f"/{r['platform']}" if r["platform"] else "")
    headline = next(iter(iso.values()))  # Landlock on Linux, the containment on Windows
    out = [f"agent-sandbox: {r['agent']} exited with code {r['exit_code']} after {_duration(r['duration_s'])} ({where}; {headline})"]
    if net is None:
        out.append("  network: not logged in this network mode")
    else:
        up = sum(h["bytes_up"] for h in net["hosts"])
        down = sum(h["bytes_down"] for h in net["hosts"])
        conns = sum(h["connections"] for h in net["hosts"])
        out.append(f"  network: {_n(len(net['hosts']), 'host')}, {_n(conns, 'connection')}, {_size(up)} up / {_size(down)} down")
    if net and net["denied"]:
        shown = ", ".join(f"{d['target']} x{d['count']} ({d['reason']})" for d in net["denied"][:5])
        more = f", +{len(net['denied']) - 5} more" if len(net["denied"]) > 5 else ""
        out.append(f"  blocked: {shown}{more}")
    if net and net.get("malformed"):
        out.append(f"  note: {net['malformed']} malformed proxy log line(s) skipped")
    changes = r["project_changes"]
    if changes is not None:
        kinds = {}
        for f in changes["files"]:
            kinds[f["change"]] = kinds.get(f["change"], 0) + 1
        detail = f" ({', '.join(f'{n} {k}' for k, n in sorted(kinds.items()))})" if kinds else ""
        out.append(f"  project: {_n(len(changes['commits']), 'new commit')}, {_n(changes['files_total'], 'file')} changed{detail}")
    out += [f"  note: {n}" for n in r["notes"]]
    out += [f"  suggestion: {s}" for s in r["suggestions"]]
    if path:
        out.append(f"  report: {path}")
    return out


def _md_cell(s: str) -> str:
    """Escapes a value interpolated into a Markdown table cell."""
    return s.replace("|", "\\|")


def _md_code(s: str) -> str:
    """Escapes a value interpolated into a Markdown inline-code span."""
    return s.replace("`", "'")


def markdown(r: dict) -> str:
    net, iso = r["network"], r["isolation"]
    t = lambda ts: time.strftime("%H:%M:%S", time.localtime(ts))  # noqa: E731
    lines = [
        f"# agent-sandbox session: {r['agent']} ({r['started']})", "",
        "- Command:", "", "  ```",
        *("  " + _md_code(_clean(line)) for line in shlex.join(r["command"]).splitlines()),
        "  ```", "",
        f"- Project: `{_md_code(_clean(r['project']))}`",
        f"- Exit code {r['exit_code']} after {_duration(r['duration_s'])}",
        f"- Backend: {r['backend']}" + (f" (gVisor platform {r['platform']})" if r["platform"] else ""),
        *(f"- {name.capitalize()}: {value}" for name, value in iso.items()),
        f"- Allowlist: {', '.join(r['allowlist']) or '(none)'} on ports {', '.join(map(str, r['ports']))}", "",
        "## Network", "",
    ]
    if net is None:
        lines.append("Not logged: no proxy carried the traffic in this network mode.")
    else:
        lines += ["| Destination | Connections | Up | Down | First | Last |", "|---|---:|---:|---:|---|---|"]
        lines += [f"| {_md_cell(h['target'])} | {h['connections']} | {_size(h['bytes_up'])} | {_size(h['bytes_down'])} | {t(h['first'])} | {t(h['last'])} |" for h in net["hosts"]]
        if not net["hosts"]:
            lines.append("| (no connections) | | | | | |")
        lines += ["", "### Blocked", ""]
        lines += [f"- `{_md_code(d['target'])}` x{d['count']}, first at {t(d['first'])}: {d['reason']}" for d in net["denied"]] or ["None."]
        if net["unused_allowlist"]:
            lines += ["", f"Allowlisted but not used this session: {', '.join(net['unused_allowlist'])}"]
    changes = r["project_changes"]
    lines += ["", "## Project changes", ""]
    if changes is None:
        lines.append("Not a git repository; changes not tracked.")
    else:
        lines += ["Commits made during the session:", ""] + [f"- {c}" for c in changes["commits"]] if changes["commits"] else ["No commits."]
        lines += ["", f"Files whose content changed during the session ({changes['files_total']}; edits that predate the session are excluded):", ""]
        lines += [f"- {f['change']}: `{_md_code(f['path'])}`" for f in changes["files"]] or ["None."]
        if changes["files_total"] > len(changes["files"]):
            lines.append(f"- ... {changes['files_total'] - len(changes['files'])} more")
    if r["notes"] or r["suggestions"]:
        lines += ["", "## Notes and suggestions", ""] + [f"- {n}" for n in r["notes"]] + [f"- {s}" for s in r["suggestions"]]
    return "\n".join(lines) + "\n"


def save(r: dict, access_log: Path | None) -> Path:
    REPORTS.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(REPORTS, 0o700)
    base = str(REPORTS / f"{time.strftime('%Y%m%d-%H%M%S')}-{r['agent']}")
    # Two sessions of the same agent within one second must not overwrite each other.
    stem, n = base, 0
    while os.path.lexists(stem + ".md"):
        n += 1
        stem = f"{base}-{n}"

    def write(path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        os.chmod(path, 0o600)  # reports name hosts, paths and commit subjects: user-only

    write(Path(stem + ".json"), json.dumps(r, indent=1))
    if access_log and access_log.exists():
        write(Path(stem + ".access.log"), access_log.read_text(errors="replace"))
    md = Path(stem + ".md")
    write(md, markdown(r))
    return md


def latest() -> Path | None:
    reports = sorted(REPORTS.glob("*.md")) if REPORTS.is_dir() else []
    return reports[-1] if reports else None
