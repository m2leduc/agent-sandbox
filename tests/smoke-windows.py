"""End-to-end check of every isolation boundary on this Windows machine:

  python tests\\smoke-windows.py

Uses a throwaway project, config and report directory under %TEMP%; needs MXC installed
(install.ps1, or MXC_BIN_DIR), Git and Node.js in C:\\Program Files, and internet access to
example.com. Proxy-mode checks run only where Windows supports MXC's loopback proxy.
"""

import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LAUNCHER = REPO / "libexec" / "agent_sandbox_win.py"
sys.path.insert(0, str(REPO / "libexec"))

work = Path(tempfile.mkdtemp(prefix="agent-sandbox-smoke-"))
project, secret, shared_ro = work / "project", work / "secret", work / "shared-ro"
project.mkdir()
secret.mkdir()
shared_ro.mkdir()
(secret / "s.txt").write_text("SECRET")
(shared_ro / "data.txt").write_text("shared-ok")
host_marker = Path(tempfile.gettempdir()) / f"agent-sandbox-smoke-{os.getpid()}.host"
host_marker.write_text("host")
atexit.register(lambda: (shutil.rmtree(work, onexc=lambda f, p, e: (os.chmod(p, 0o666), f(p))),  # git objects are read-only
                         host_marker.unlink(missing_ok=True)))
subprocess.run(["git", "init", "-q", str(project)], check=True)
(work / "real").mkdir()
# fakeagent has no [agent] table, so agent-rw (granted only to [agent."node"]) must be
# denied to it. MXC denials block data access but still answer existence/metadata queries
# (names beside the way down are listable — see the README's Windows gaps), so probe a
# write, not `if exist`: the redirection fails on a denied directory.
(work / "real" / "fakeagent.cmd").write_text(
    "@echo off\r\necho REAL-AGENT-RAN\r\n"
    f"echo probe>\"{work / 'agent-rw'}\\fakeagent-probe.txt\" 2>nul "
    "&& echo AGENT-DIRS-LEAKED || echo NO-AGENT-DIRS\r\n")
(work / "shims").mkdir()
(work / "state-rw" / "plugins").mkdir(parents=True)  # like ~/.config/amp with its plugins pinned
(work / "state-rw" / "plugins" / "guard.ts").write_text("guard")
(work / "agent-rw").mkdir()                           # granted only to [agent."node"] below
(work / "agent-ro").mkdir()
(work / "agent-ro" / "data.txt").write_text("agent-ro-ok")
shutil.copy(REPO / "hooks" / "shims" / "require-sandbox.cmd", work / "shims" / "fakeagent.cmd")
(project / "guard.mjs").write_text(textwrap.dedent("""\
    const mod = await import(process.argv[2]);
    let handler;
    mod.default({ on: (event, h) => { handler = h } });
    process.exit(handler().action === 'allow' ? 0 : 2);
    """))
GUARD = (REPO / "hooks" / "amp" / "agent-sandbox-guard.ts").as_uri()
NODE = shutil.which("node")
os.environ.update({
    "AGENT_SANDBOX_CONFIG": str(work / "config.toml"),
    "XDG_STATE_HOME": str(work / "state"),  # sessions and reports stay out of your real ones
    "PATH": f"{work / 'shims'};{work / 'real'};{os.environ['PATH']}",
    "AGENT_SANDBOX_SMOKE_SECRET": "must-not-pass",
    "SMOKE_PROJECT_VAR": "granted-by-project",
    "SMOKE_AGENT_VAR": "granted-by-agent",
})


def write_config(mode: str) -> None:
    ro = ["C:/Program Files", (REPO / "hooks").as_posix(), (work / "shims").as_posix(), (work / "real").as_posix()]
    (work / "config.toml").write_text(textwrap.dedent(f"""\
        read_write = {json.dumps([(work / "state-rw").as_posix()])}
        read_only = {json.dumps(ro + [(work / "state-rw" / "plugins").as_posix()])}
        projects = {json.dumps([work.as_posix()])}
        pass_env = ["TERM"]
        [network]
        mode = "{mode}"
        ports = [443]
        allow = ["example.com", "localtest.me"]   # localtest.me resolves to 127.0.0.1

        [project.{json.dumps(project.as_posix())}]
        read_only = {json.dumps([(work / "shared-ro").as_posix()])}
        pass_env = ["SMOKE_PROJECT_VAR"]

        [agent."node"]
        read_write = {json.dumps([(work / "agent-rw").as_posix()])}
        read_only = {json.dumps([(work / "agent-ro").as_posix()])}
        pass_env = ["SMOKE_AGENT_VAR"]
        """))


write_config("pinned")
import agent_sandbox_win  # noqa: E402  (reads AGENT_SANDBOX_CONFIG at import)

WXC = agent_sandbox_win.wxc_exec(agent_sandbox_win.load_config())
failures = 0


def sandbox(*cmd: str, mode: str | None = None, cwd: Path = project) -> subprocess.CompletedProcess:
    args = [sys.executable, str(LAUNCHER), *(["--network", mode] if mode else []), "--", *cmd]
    return subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace")


def node(js: str, mode: str | None = None) -> subprocess.CompletedProcess:
    return sandbox(NODE, "-e", js, mode=mode)


def expect(name: str, want, result) -> None:
    global failures
    got = result.returncode if isinstance(result, subprocess.CompletedProcess) else result
    ok = got == want if not callable(want) else want(result)
    if ok:
        print(f"ok   {name}")
        return
    failures += 1
    print(f"FAIL {name} (got {got!r})")
    if isinstance(result, subprocess.CompletedProcess):
        for line in (result.stdout + result.stderr).splitlines()[:8]:
            print(f"     {line}")


def can(path: str, op: str = "read") -> str:
    """JS that exits 0 if the operation succeeds and 1 if it is denied."""
    path = json.dumps(path)
    action = {"read": f"fs.readFileSync({path})", "list": f"fs.readdirSync({path})",
              "write": f"fs.writeFileSync({path}, 'x')"}[op]
    return f"const fs=require('fs');try{{{action};process.exit(0)}}catch(e){{process.exit(e.code==='EPERM'||e.code==='EACCES'?1:3)}}"


def curl(*args: str, mode: str | None = None) -> subprocess.CompletedProcess:
    return sandbox("curl.exe", "-sS", "-m", "15", "-o", "NUL", *args, mode=mode)


# ------------------------------------------------------------------ guards (outside)
expect("Amp guard blocks outside the sandbox", 2, subprocess.run([NODE, str(project / "guard.mjs"), GUARD], capture_output=True))
expect("launch shim refuses outside the sandbox", 126, subprocess.run(["cmd", "/d", "/c", "fakeagent"], capture_output=True))

# ------------------------------------------------------------------ filesystem
print("--- filesystem")
expect("Amp guard allows inside", 0, sandbox(NODE, str(project / "guard.mjs"), GUARD))
expect("launch shim runs the agent inside", lambda r: "REAL-AGENT-RAN" in r.stdout, sandbox("fakeagent"))
expect("project is writable", 0, node(can(str(project / "f.txt"), "write")))
expect("project read_only grant is readable", 0, node(can(str(shared_ro / "data.txt"), "read")))
expect("project read_only grant is not writable", 1, node(can(str(shared_ro / "w.txt"), "write")))
expect("project pass_env grant passes through", 0, node("process.exit(process.env.SMOKE_PROJECT_VAR === 'granted-by-project' ? 0 : 1)"))
expect("read-write config paths are writable", 0, node(can(str(work / "state-rw" / "x.txt"), "write")))
# The container's own per-run folders must be writable (README: "%TEMP% and %LOCALAPPDATA%
# are the container's own per-run folders"). Amp mkdirs %LOCALAPPDATA%\amp at startup; if
# the way down to the profile folder under Packages is denied, that mkdir gets EPERM.
expect("the container's own %TEMP% is writable", 0, node(
    "const fs=require('fs'),p=require('path');"
    "const f=p.join(process.env.TEMP,'agent-sandbox-smoke.txt');"
    "fs.writeFileSync(f,'x');process.exit(fs.readFileSync(f,'utf8')==='x'?0:1)"))
expect("the container's own %LOCALAPPDATA% accepts new folders", 0, node(
    "const fs=require('fs'),p=require('path');"
    "const d=p.join(process.env.LOCALAPPDATA,'agent-sandbox-smoke');"
    "fs.mkdirSync(d,{recursive:true});process.exit(fs.existsSync(d)?0:1)"))
expect("per-agent read_write is writable", 0, node(can(str(work / "agent-rw" / "x.txt"), "write")))
expect("per-agent read_only is readable", 0, node(can(str(work / "agent-ro" / "data.txt"), "read")))
expect("per-agent read_only is not writable", 1, node(can(str(work / "agent-ro" / "w.txt"), "write")))
expect("per-agent pass_env passes through", 0, node("process.exit(process.env.SMOKE_AGENT_VAR === 'granted-by-agent' ? 0 : 1)"))
expect("a command without an agent table gets no agent directories",
       lambda r: "NO-AGENT-DIRS" in r.stdout and "AGENT-DIRS-LEAKED" not in r.stdout,
       sandbox("fakeagent"))
expect("a read-only path inside a read-write one stays read-only", 1, node(can(str(work / "state-rw" / "plugins" / "guard.ts"), "write")))
expect("... and can't be renamed away", 1, node(
    f"try{{require('fs').renameSync({json.dumps(str(work / 'state-rw' / 'plugins'))},{json.dumps(str(work / 'state-rw' / 'moved'))});process.exit(0)}}"
    "catch(e){process.exit(1)}"))
expect("Windows directory is read-only", 1, node(can(os.path.join(os.environ["SystemRoot"], "agent-sandbox-test.txt"), "write")))
expect("a sibling of the project is not readable", 1, node(can(str(secret / "s.txt"))))
expect("host temp files are not readable", 1, node(can(str(host_marker))))
documents = Path.home() / "Documents"
if documents.is_dir():
    expect("the rest of the user profile is not listable", 1, node(can(str(documents), "list")))
os.system(f'mklink /J "{project / "escape"}" "{secret}" >NUL')
expect("a junction in the project does not reach outside", 1, node(can(str(project / "escape" / "s.txt"))))
if secret.is_relative_to(os.environ["LOCALAPPDATA"]):  # "Local Settings" is a junction to AppData\Local
    legacy = Path.home() / "Local Settings" / secret.relative_to(os.environ["LOCALAPPDATA"]) / "s.txt"
    expect("legacy profile junctions do not bypass denials", 1, node(can(str(legacy))))
expect("the session's policy and logs are not readable", 1, node(
    "const fs=require('fs'),p=require('path');const s=p.basename(p.dirname(process.env.AGENT_SANDBOX_TOKEN_FILE));"
    f"try{{fs.readFileSync(p.join({json.dumps(str(work / 'state' / 'agent-sandbox' / 'sessions'))},s,'policy.json'));process.exit(0)}}"
    "catch(e){process.exit(e.code==='EPERM'?1:3)}"))
expect("the token file is read-only", 1, node(
    "try{require('fs').writeFileSync(process.env.AGENT_SANDBOX_TOKEN_FILE,'x');process.exit(0)}catch(e){process.exit(1)}"))
expect("reports are not readable", 1, node(can(str(work / "state" / "agent-sandbox" / "reports"), "list")))
expect("private TEMP is writable and is not the host's", 0, node(
    "const fs=require('fs'),os=require('os'),p=require('path');const t=os.tmpdir();"
    f"fs.writeFileSync(p.join(t,'smoke-{os.getpid()}.in'),'x');process.exit(t.toLowerCase()==={json.dumps(tempfile.gettempdir().lower())}?1:0)"))
expect("sandbox temp files don't reach the next session", 1, node(
    f"try{{require('fs').readFileSync(require('path').join(require('os').tmpdir(),'smoke-{os.getpid()}.in'));process.exit(0)}}catch(e){{process.exit(1)}}"))
expect("environment is an allowlist", 0, node("process.exit(process.env.AGENT_SANDBOX_SMOKE_SECRET===undefined?0:1)"))
# .git is read-only inside (as on Linux): the host launcher runs git for the session report,
# and git executes a repository's configured commands (core.fsmonitor, clean filters) — a
# writable .git is a sandbox-to-host RCE chain. Committing inside now fails, as on Linux.
expect(".git is read-only", 1, node(can(str(project / ".git" / "config"), "write")))
expect("git commit inside fails (.git read-only)", lambda r: r.returncode != 0,
       sandbox("git", "-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid",
               "commit", "-q", "--allow-empty", "-m", "smoke"))
# A symlinked .git is refused: the read-only grant would follow the link while the target
# stays writable at its real path inside the read-write tree. Needs symlink privilege
# (Developer Mode); skipped without it.
linkgit = work / "linkgit"
subprocess.run(["git", "init", "-q", str(linkgit)], check=True)
(linkgit / ".git").rename(work / "real-git")
if os.system(f'mklink /D "{linkgit / ".git"}" "{work / "real-git"}" >NUL') == 0:
    expect("a symlinked .git refuses to start", 1, sandbox(NODE, "-e", "0", cwd=linkgit))
else:
    print("skip symlinked .git test needs symlink privilege (Developer Mode)")
# A configured read-only pin that does not exist yet inside a read-write root is refused,
# so the agent cannot create it inside for the host tool to load later.
cfg = (work / "config.toml").read_text()
old_ro = f'read_only = {json.dumps([(work / "agent-ro").as_posix()])}'
assert old_ro in cfg, "agent read_only line not found in smoke config"
(work / "config-missing-pin.toml").write_text(
    cfg.replace(old_ro, f'read_only = {json.dumps([(work / "agent-ro").as_posix(), (work / "agent-rw" / "missing-pin").as_posix()])}'))
os.environ["AGENT_SANDBOX_CONFIG"] = str(work / "config-missing-pin.toml")
expect("a missing per-agent pin inside the agent's read_write refuses to start", 1, sandbox(NODE, "-e", "0"))
os.environ["AGENT_SANDBOX_CONFIG"] = str(work / "config.toml")
expect("package caches are sandbox-only (env)", 0, node(
    "process.exit(process.env.UV_CACHE_DIR && process.env.npm_config_cache ? 0 : 1)"))
expect("host uv cache is not writable", 1, node(can(str(Path(os.environ["LOCALAPPDATA"]) / "uv" / "cache" / "poison.txt"), "write")))
expect("host npm cache is not writable", 1, node(can(str(Path(os.environ["LOCALAPPDATA"]) / "npm-cache" / "poison.txt"), "write")))
(project / "main.js").write_text("console.log('main ok')\n")
expect("node runs a script (path canonicalization works)", lambda r: "main ok" in r.stdout, sandbox(NODE, str(project / "main.js")))
expect("nothing reaches the terminal before the agent's output", lambda r: r.stdout.splitlines()[:1] == ["FIRST"],
       subprocess.run([sys.executable, str(LAUNCHER), "--", "cmd", "/d", "/c", "echo FIRST"], cwd=project,
                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))

# ------------------------------------------------------------------ network
print("--- network: pinned")
expect("direct egress to other addresses is impossible", 7, curl("https://1.1.1.1", "-k"))
expect("allowlisted host works", 0, curl("-f", "https://example.com"))
expect("other hosts are unreachable", lambda r: r.returncode in (6, 7, 28), curl("https://pypi.org"))
expect("plain HTTP is refused", lambda r: r.returncode in (7, 28), curl("http://example.com"))
expect("allowlisted name resolving to 127.0.0.1 is skipped", lambda r: r.returncode != 0 and "private address" in r.stderr,
       curl("https://localtest.me"))
expect("exit report says connections were not logged", lambda r: "network: not logged" in r.stderr, curl("https://example.com"))

print("--- network: allowlist proxy (rules, on the host)")
from allowlist_proxy import AllowlistProxy  # noqa: E402
import report  # noqa: E402
log = work / "proxy-access.log"
proxy = AllowlistProxy(["example.com", "localtest.me"], [443], log)
url = f"http://127.0.0.1:{proxy.start()}"
host_curl = lambda target: subprocess.run(["curl.exe", "-sS", "-m", "15", "-o", "NUL", "-x", url, target], capture_output=True).returncode  # noqa: E731
expect("allowlisted host works via proxy", 0, host_curl("https://example.com"))
expect("other hosts are refused by proxy", 7, host_curl("https://pypi.org"))
expect("plain HTTP is refused by proxy", 0, host_curl("http://example.com"))  # 403 page; the log decides
expect("other ports are refused by proxy", 7, host_curl("https://example.com:8443"))
expect("allowlisted name resolving to 127.0.0.1 is refused", 7, host_curl("https://localtest.me"))
proxy.stop()
reasons = {d["target"]: d["reason"] for d in report.network_activity(log, ["example.com", "localtest.me"], [443])["denied"]}
expect("proxy log gives each refusal its reason", {
    "pypi.org:443": "not in allowlist", "http://example.com/": "plain HTTP; only HTTPS via CONNECT is allowed",
    "example.com:8443": "port 8443 not allowed", "localtest.me:443": "resolves to a private, loopback or link-local address"}, reasons)

print("--- network: allowlist proxy (inside)")
attempt = node("process.exit(0)", mode="proxy")
if "loopback proxy" not in attempt.stderr:
    write_config("proxy")
    expect("direct egress is impossible", lambda r: r.returncode in (7, 28), curl("--noproxy", "*", "https://1.1.1.1", "-k"))
    expect("allowlisted host works via proxy", 0, curl("-f", "https://example.com"))
    expect("other hosts are refused by proxy", 7, curl("https://pypi.org"))
    expect("allowlisted name resolving to 127.0.0.1 is refused", 7, curl("https://localtest.me"))
    expect("exit report lists the blocked host", lambda r: "blocked: pypi.org:443" in r.stderr, curl("https://pypi.org"))
    write_config("pinned")
else:
    print("skip this Windows build has no MXC loopback proxy support")
    expect("proxy mode refuses to start without OS support", 1, attempt)

# ------------------------------------------------------------------ terminal (ConPTY)
print("--- terminal")
node_pty = WXC.parents[4] / "node-pty"
if node_pty.is_dir():
    (project / "tty.js").write_text(textwrap.dedent("""\
        console.log('TTY ' + [process.stdin.isTTY, process.stdout.isTTY, process.stdout.columns].join(' '));
        process.stdout.on('resize', () => console.log('RESIZE ' + process.stdout.columns));
        process.stdin.setRawMode(true);
        process.stdin.on('data', (d) => { console.log('KEY ' + d[0]); if (d[0] === 113) process.exit(0); });
        """))
    (project / "tick.js").write_text("setInterval(() => console.log('tick'), 500)\n")
    (work / "pty.js").write_text(textwrap.dedent("""\
        const pty = require(process.argv[2]);
        const steps = JSON.parse(process.argv[3]);
        const p = pty.spawn('cmd.exe', ['/d', '/c', ...process.argv.slice(4)], { cols: 100, rows: 30, cwd: process.cwd(), useConpty: true });
        let out = '';
        p.onData((d) => { out += d; });
        let i = 0;
        const t = setInterval(() => { const s = steps[i++]; if (s === 'RESIZE') p.resize(120, 40); else if (s !== undefined) p.write(s); }, 2000);
        p.onExit(() => { clearInterval(t); console.log(JSON.stringify(out.replace(/\\x1b\\[[0-9;?]*[A-Za-z]/g, ''))); process.exit(0); });
        setTimeout(() => { console.log(JSON.stringify(out)); process.exit(1); }, 60000);
        """))
    entry = str(REPO / "bin" / "agent-sandbox.cmd")

    def pty(steps: list[str], *cmd: str) -> str:
        r = subprocess.run([NODE, str(work / "pty.js"), str(node_pty), json.dumps(steps), entry, *cmd],
                           cwd=project, capture_output=True, text=True)
        return json.loads(r.stdout.splitlines()[-1]) if r.stdout.strip() else ""

    out = pty(["", "RESIZE", "\x03", "q"], NODE, "tty.js")
    expect("the agent gets a real console (TTY, size)", lambda o: "TTY true true 100" in o, out)
    expect("raw-mode keys arrive, Ctrl-C included", lambda o: "KEY 3" in o and "KEY 113" in o, out)
    expect("resizing reaches the agent", lambda o: "RESIZE 120" in o, out)
    expect("the exit summary follows the agent's output", lambda o: o.find("agent-sandbox: node exited") > o.find("KEY 113"), out)
    out = pty(["", f"node tick.js\r", "\x03", "echo ALIVE-AFTER-CTRLC\r", "exit\r", "N\r"], "cmd.exe")
    expect("Ctrl-C stops the program, not the sandbox", lambda o: "tick" in o and "ALIVE-AFTER-CTRLC" in o.split("echo ALIVE-AFTER-CTRLC", 1)[-1], out)
else:
    print(f"skip node-pty not found next to MXC ({node_pty})")

print()

print("all checks passed" if failures == 0 else f"{failures} check(s) failed")
sys.exit(failures)
