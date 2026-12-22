"""Unit tests for the session-report hardening in libexec/report.py and the launcher's
stale-session sweep in bin/agent-sandbox:

  python3 tests/report-checks.py

Covers _clean() (control-character stripping of sandbox-originated values),
network_activity() (sanitizing, malformed-line skipping, no SNI fields), _hashes()/
_blob_id() (local git blob ids that match ls-tree for files and symlinks), markdown()
escaping, squid_config() (no dead ssl_bump directives), and sweep_stale_sessions()
(removes only verified-dead, past-grace session directories).
"""

import importlib.machinery
import importlib.util
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


sys.path.insert(0, str(REPO / "libexec"))
report = load("report", REPO / "libexec" / "report.py")
linux = load("launcher", REPO / "bin" / "agent-sandbox")

failures = 0


def check(name, ok):
    global failures
    print(("ok   " if ok else "FAIL ") + name)
    failures += 0 if ok else 1


def git(project, *args):
    return subprocess.run(["git", "-C", str(project), "-c", "commit.gpgsign=false", *args],
                          capture_output=True, text=True).stdout


with tempfile.TemporaryDirectory(prefix="agent-sandbox-report-test-") as tmp:
    tmp = Path(tmp)

    # --- _clean strips terminal control sequences and newlines
    # (each control char becomes '?'; the printable remainder of an escape sequence is
    # inert without its ESC/BEL/C1 introducer)
    check("_clean strips ESC/OSC/C1/newlines",
          report._clean("a\x1b[31m\x1b]52;c;evil\x07b\x9bc\rd\ne") == "a?[31m?]52;c;evil?b?c?d?e")
    check("_clean leaves plain text alone", report._clean("example.com:443") == "example.com:443")

    # --- network_activity sanitizes and skips malformed lines
    log = tmp / "access.log"
    log.write_text(
        "1797887046.080 2 TCP_TUNNEL/200 CONNECT \x1b[31mevil.example.com:443 506 1904\n"
        "notanumber 2 TCP_DENIED/403 CONNECT x.example.com:443 0 0\n"
        "1797887047.080 2 TCP_DENIED/403 CONNECT pypi.org:443 0 0\n"
        "short line\n")
    net = report.network_activity(log, ["example.com"], [443])
    check("network_activity strips control characters from targets",
          net["hosts"][0]["target"] == "?evil.example.com:443" or "?" in net["hosts"][0]["target"]
          and "\x1b" not in net["hosts"][0]["target"])
    check("network_activity counts and skips malformed lines", net["malformed"] == 2)
    check("network_activity still parses the valid denied line",
          any(d["target"] == "pypi.org:443" for d in net["denied"]))
    check("network_activity has no SNI fields", "sni_mismatches" not in net and "no_sni" not in net
          and all("snis" not in h for h in net["hosts"]))

    # --- summary/markdown render no raw control characters
    r = {"agent": "x", "command": ["x"], "backend": "bwrap", "platform": None, "project": str(tmp),
         "started": "t", "duration_s": 1, "exit_code": 0, "isolation": {"landlock": "x"},
         "allowlist": ["example.com"], "ports": [443], "network": net, "deny": [],
         "project_changes": None, "notes": [], "suggestions": []}
    rendered = "\n".join(report.summary(r, None)) + report.markdown(r)
    check("summary+markdown contain no control characters",
          not any(ord(c) < 32 and c not in "\n\t" or 0x7f <= ord(c) <= 0x9f for c in rendered))

    # --- markdown escaping of table cells and code spans
    net2 = dict(net)
    net2["hosts"] = [{"target": "a|b`c.example.com:443", "connections": 1, "bytes_up": 0,
                      "bytes_down": 0, "first": 0.0, "last": 0.0}]
    net2["denied"] = [{"target": "a|b`c.example.com:443", "host": "a|b`c.example.com",
                       "reason": "not in allowlist", "count": 1, "first": 0.0}]
    r2 = dict(r, network=net2)
    md = report.markdown(r2)
    check("markdown escapes pipes in table cells", "a\\|b" in md)
    check("markdown escapes backticks in code spans", "- `a|b'c.example.com:443`" in md)

    # --- the project path and command lines are escaped too (code span / fence break-out)
    r3 = dict(r, project=str(tmp) + "`evil", command=["x", "\n```\n"])
    md3 = report.markdown(r3)
    check("markdown escapes backticks in the project path", f"- Project: `{str(tmp)}'evil`" in md3)
    check("markdown command lines cannot close the code fence",
          sum(1 for l in md3.splitlines() if l.strip() == "```") == 2)

    # --- _hashes matches git's tree ids for files and symlinks
    proj = tmp / "proj"
    proj.mkdir()
    subprocess.run(["git", "init", "-q", str(proj)], check=True)
    (proj / "real.txt").write_text("hello\n")
    os.symlink("real.txt", proj / "link.txt")
    (proj / "weird\nname.txt").write_text("newline\n")
    git(proj, "add", "-A")
    git(proj, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "x")
    tree = {}
    for entry in git(proj, "ls-tree", "-r", "-z", "HEAD").split("\0"):
        if entry:
            meta, path = entry.split("\t", 1)
            tree[path] = meta.split()[2]
    paths = ["real.txt", "link.txt", "weird\nname.txt", "missing.txt"]
    got = report._hashes(str(proj), paths)
    check("_hashes matches ls-tree for a regular file", got["real.txt"] == tree["real.txt"])
    check("_hashes matches ls-tree for a symlink (link text, not target content)",
          got["link.txt"] == tree["link.txt"])
    check("_hashes handles a filename containing a newline", got["weird\nname.txt"] == tree["weird\nname.txt"])
    check("_hashes returns None for a missing path", got["missing.txt"] is None)

    # --- special files are never opened (a FIFO would block forever) and get a type tag
    os.mkfifo(proj / "pipe")

    def _alarm(*_):
        raise TimeoutError("hashing a FIFO blocked")
    signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(10)
    try:
        got2 = report._hashes(str(proj), ["pipe", "real.txt"])
    finally:
        signal.alarm(0)
    check("_hashes tags a FIFO without opening it", got2["pipe"].startswith("special:"))
    check("_hashes still hashes regular files beside a FIFO", got2["real.txt"] == tree["real.txt"])

    # --- squid_config carries no dead ssl_bump directives or SNI log field
    conf = linux.squid_config(tmp, 3128, ["example.com"], [443], [], legacy_tls=False)
    check("squid_config has no ssl_bump directives", "ssl_bump" not in conf and "SslBump" not in conf)
    check("squid_config has no %ssl log code", "%ssl" not in conf)
    check("squid_config still emits the https_port TLS hop", "https_port 127.0.0.1:3128" in conf)

    # --- sweep_stale_sessions removes only verified-dead, past-grace directories
    runtime = tmp / "runtime"
    runtime.mkdir()

    def session(name, pid_text, age_s):
        d = runtime / name
        d.mkdir()
        if pid_text is not None:
            (d / "launcher.pid").write_text(pid_text)
        old = time.time() - age_s
        os.utime(d, (old, old))
        return d

    dead = session("agent-sandbox-dead", "999999", 3600)       # dead pid, old: removed
    live = session("agent-sandbox-live", str(os.getpid()), 3600)  # live pid: kept
    fresh = session("agent-sandbox-fresh", "999999", 10)        # dead pid, in grace: kept
    nofile = session("agent-sandbox-nofile", None, 3600)        # no pid file: kept
    linux.sweep_stale_sessions(str(runtime))
    check("sweep removes a dead launcher's old session dir", not dead.exists())
    check("sweep keeps a live launcher's session dir", live.exists())
    check("sweep keeps a dead launcher's dir inside the grace period", fresh.exists())
    check("sweep keeps a dir without a launcher.pid", nofile.exists())

# --- save() gives same-second sessions distinct files (filename collision regression)
with tempfile.TemporaryDirectory(prefix="agent-sandbox-save-test-") as tmp4:
    report.REPORTS = Path(tmp4) / "reports"
    r3 = {"agent": "collide", "command": ["true"], "backend": "bwrap", "platform": None,
          "project": tmp4, "started": "t", "duration_s": 0, "exit_code": 0,
          "isolation": {"landlock": "x"}, "allowlist": [], "ports": [443], "network": None,
          "deny": [], "project_changes": None, "notes": [], "suggestions": []}
    real_strftime = report.time.strftime
    report.time.strftime = lambda *a: "20260101-000000"  # freeze the clock: same second
    try:
        p1 = report.save(r3, None)
        p2 = report.save(r3, None)
    finally:
        report.time.strftime = real_strftime
    check("save gives same-second sessions distinct report files",
          p1 != p2 and p1.exists() and p2.exists())

print("FAIL" if failures else "all ok", f"({failures} failures)" if failures else "")
sys.exit(1 if failures else 0)
