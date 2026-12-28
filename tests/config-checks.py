"""Unit tests for the launch-time guards in bin/agent-sandbox and libexec/agent_sandbox_win.py:

  python3 tests/config-checks.py

Covers creatable_pins() (fail closed on configured read-only paths that do not exist yet
inside a read-write root) and git_metadata_dirs() / project_root() (refuse a symlinked .git,
whose read-only bind would follow the link while the target stays writable at its real path).
The Windows module imports on Linux, so its helpers are tested here too (path semantics are
posix on this machine; normcase is the identity).
"""

import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


linux = load("launcher", REPO / "bin" / "agent-sandbox")
sys.path.insert(0, str(REPO / "libexec"))
windows = load("agent_sandbox_win", REPO / "libexec" / "agent_sandbox_win.py")

failures = 0


def check(name, ok):
    global failures
    print(("ok   " if ok else "FAIL ") + name)
    failures += 0 if ok else 1


def dies(fn):
    try:
        fn()
        return False
    except SystemExit:
        return True


with tempfile.TemporaryDirectory(prefix="agent-sandbox-config-test-") as tmp:
    tmp = Path(tmp)
    rw = tmp / "rw"
    rw.mkdir()
    outside = tmp / "outside"
    outside.mkdir()

    for label, mod in (("linux", linux), ("windows", windows)):
        # --- creatable_pins
        (rw / "exists.txt").write_text("x")
        pins = [str(rw / "exists.txt"), str(rw / "missing.txt"), str(outside / "missing.txt"), 42]
        got = mod.creatable_pins(pins, [str(rw)])
        check(f"{label}: creatable_pins flags only the missing pin inside the rw root",
              got == [(str(rw / "missing.txt"), str(rw))])
        check(f"{label}: creatable_pins ignores missing pins outside rw roots", got == [(str(rw / "missing.txt"), str(rw))])
        # A dangling symlink at the pinned path: the link itself sits in the writable root
        # and can be replaced, even though its (missing) target points outside it.
        if not os.path.lexists(rw / "dangling"):
            os.symlink(str(outside / "gone"), rw / "dangling")
        got = mod.creatable_pins([str(rw / "dangling")], [str(rw)])
        check(f"{label}: creatable_pins flags a dangling symlink inside the rw root",
              got == [(str(rw / "dangling"), str(rw))])

        # --- git_metadata_dirs
        repo = tmp / label / "repo"
        repo.mkdir(parents=True)
        (repo / ".git").mkdir()
        check(f"{label}: git_metadata_dirs pins a real .git directory",
              mod.git_metadata_dirs([str(repo)]) == [str(repo / ".git")])
        plain = tmp / label / "plain"
        plain.mkdir()
        check(f"{label}: git_metadata_dirs skips roots without .git", mod.git_metadata_dirs([str(plain)]) == [])
        worktree = tmp / label / "worktree"
        worktree.mkdir()
        (worktree / ".git").write_text("gitdir: /elsewhere\n")
        check(f"{label}: git_metadata_dirs accepts a .git file (worktree)",
              mod.git_metadata_dirs([str(worktree)]) == [str(worktree / ".git")])
        # A .git file's gitdir: target inside the root is pinned too; one outside the roots
        # is not (it is not mounted at all, and pinning it would widen what is readable).
        wt2 = tmp / label / "wt2"
        (wt2 / "realgit").mkdir(parents=True)
        (wt2 / ".git").write_text("gitdir: ./realgit\n")
        check(f"{label}: git_metadata_dirs pins a gitdir: target inside the root",
              mod.git_metadata_dirs([str(wt2)]) == [str(wt2 / ".git"), os.path.realpath(wt2 / "realgit")])
        wt3 = tmp / label / "wt3"
        wt3.mkdir()
        (wt3 / ".git").write_text(f"gitdir: {outside}\n")
        check(f"{label}: git_metadata_dirs does not pin a gitdir: target outside the roots",
              mod.git_metadata_dirs([str(wt3)]) == [str(wt3 / ".git")])
        linked = tmp / label / "linked"
        (linked / "realgit").mkdir(parents=True)
        os.symlink(linked / "realgit", linked / ".git")
        check(f"{label}: git_metadata_dirs refuses a symlinked .git",
              dies(lambda: mod.git_metadata_dirs([str(linked)])))

        # --- project_root refuses a symlinked .git, accepts a real one
        proj = tmp / label / "proj"
        (proj / "sub").mkdir(parents=True)
        (proj / "realgit").mkdir()
        os.symlink(proj / "realgit", proj / ".git")
        cwd = os.getcwd()
        os.chdir(proj / "sub")
        try:
            check(f"{label}: project_root refuses a symlinked .git",
                  dies(lambda: mod.project_root([str(tmp)])))
            os.unlink(proj / ".git")
            (proj / ".git").mkdir()
            check(f"{label}: project_root accepts a real .git directory",
                  mod.project_root([str(tmp)]) == str(proj))
        finally:
            os.chdir(cwd)

        # --- worktree_context & project_grant fallback
        src_root = tmp / label / "src"
        other_root = tmp / label / "other"
        main_repo = src_root / "main"
        wt_dir = src_root / "main-wt"
        wt_gitdir = main_repo / ".git" / "worktrees" / "main-wt"
        wt_gitdir.mkdir(parents=True)
        wt_dir.mkdir(parents=True)
        (wt_dir / ".git").write_text(f"gitdir: {wt_gitdir}\n")
        (wt_gitdir / "commondir").write_text("../..\n")
        (wt_gitdir / "gitdir").write_text(f"{wt_dir / '.git'}\n")
        check(f"{label}: worktree_context returns main repo and git metadata for verified worktree",
              mod.worktree_context(str(wt_dir), [str(src_root)])
              == (os.path.realpath(main_repo), [os.path.realpath(wt_gitdir), os.path.realpath(main_repo / ".git")]))
        check(f"{label}: worktree_context returns (None, []) for normal .git directory",
              mod.worktree_context(str(main_repo), [str(src_root)]) == (None, []))

        cfg_wt = {"project": {str(main_repo): {"network": {"allow": ["example.com"]}}}}
        check(f"{label}: project_grant falls back to main repo for a verified worktree",
              mod.project_grant(cfg_wt, str(wt_dir), os.path.realpath(main_repo))
              == {"network": {"allow": ["example.com"]}})
        cfg_wt_override = {"project": {str(main_repo): {"a": 1}, str(wt_dir): {"a": 2}}}
        check(f"{label}: project_grant prefers exact worktree match over main repo",
              mod.project_grant(cfg_wt_override, str(wt_dir), os.path.realpath(main_repo)) == {"a": 2})

        # Fail-closed cases: different projects root, missing back-pointer
        other_wt = other_root / "other-wt"
        other_wt.mkdir(parents=True)
        (other_wt / ".git").write_text(f"gitdir: {wt_gitdir}\n")
        (wt_gitdir / "gitdir").write_text(f"{other_wt / '.git'}\n")
        check(f"{label}: worktree_context refuses worktree and main repo in different projects roots",
              dies(lambda: mod.worktree_context(str(other_wt), [str(src_root), str(other_root)])))
        (wt_gitdir / "gitdir").write_text(f"{other_wt / '.git'}\n")
        check(f"{label}: worktree_context refuses mismatched back-pointer",
              dies(lambda: mod.worktree_context(str(wt_dir), [str(src_root)])))

    # --- per-agent table helpers (per-agent read_write/read_only/pass_env scoping)
    for label, mod in (("linux", linux), ("windows", windows)):
        check(f"{label}: agent_list returns the list for a known key",
              mod.agent_list({"read_write": ["/a", "/b"]}, "read_write", "x") == ["/a", "/b"])
        check(f"{label}: agent_list defaults to [] for a missing key",
              mod.agent_list({}, "pass_env", "x") == [])
        check(f"{label}: agent_list refuses a non-list value",
              dies(lambda: mod.agent_list({"pass_env": "TERM"}, "pass_env", "x")))
        check(f"{label}: agent_list refuses a non-string element",
              dies(lambda: mod.agent_list({"read_only": ["/a", 42]}, "read_only", "x")))
        check(f"{label}: path_list refuses a non-list value",
              dies(lambda: mod.path_list("/a", "read_write")))
        check(f"{label}: path_list accepts a list of strings",
              mod.path_list(["/a"], "read_write") == ["/a"])

# --- the bundled default configs keep the per-agent scoping invariants
for label, rel in (("linux", "config/config.toml"), ("windows", "config/config.windows.toml")):
    cfg = tomllib.load(open(REPO / rel, "rb"))
    agents = cfg.get("agent", {})
    check(f"{label} default config: agent tables use only known keys with string lists",
          bool(agents) and all(set(t) <= {"pass_env", "read_write", "read_only"} for t in agents.values())
          and all(isinstance(v, list) and all(isinstance(x, str) for x in v)
                  for t in agents.values() for v in t.values()))
    check(f"{label} default config: no agent variable or API-key wildcard in the global pass_env",
          not any(p in cfg.get("pass_env", []) for p in
                  ("*_API_KEY", "*_API_BASE", "AMP_*", "AIDER_*", "OPENHANDS_*", "CODEX_*", "VIBE_*", "MISTRAL_*")))
    check(f"{label} default config: raw.githubusercontent.com is allowlisted for no agent",
          all("raw.githubusercontent.com" not in hosts
              for hosts in cfg.get("network", {}).get("agents", {}).values()))
    global_rw = set(cfg.get("read_write", []))
    check(f"{label} default config: no agent state directory in the global read_write",
          not any(p in global_rw for t in agents.values() for p in t.get("read_write", [])))

# --- filesystem_policy keeps the way down to the container's own profile folder
# (Packages under LOCALAPPDATA) traversable even when no granted path sits under
# AppData\Local. Otherwise Local itself is denied as an entry beside the way down,
# taking the container's per-run %TEMP%/%LOCALAPPDATA% folders with it — which is
# what broke Amp's startup mkdir of %LOCALAPPDATA%\amp when the host uv/npm cache
# grants were removed from the config.
with tempfile.TemporaryDirectory(prefix="agent-sandbox-policy-test-") as tmp2:
    root = Path(tmp2)
    local = root / "Local"
    (local / "Packages" / "sandbox.{old-guid}").mkdir(parents=True)
    (local / "uv" / "cache").mkdir(parents=True)
    proj = root / "proj"
    proj.mkdir()
    orig_localappdata = windows.LOCALAPPDATA
    orig_scandir = os.scandir
    windows.LOCALAPPDATA = str(local)
    # The ancestor walk reaches the posix root, which this test sandbox cannot list
    # (real runs scan the host drive root fine); stub scandir outside the fake tree.
    def fake_scandir(path):
        if os.path.normcase(str(path)).startswith(os.path.normcase(str(root))):
            return orig_scandir(path)
        return iter(())
    os.scandir = fake_scandir
    try:
        _, denied = windows.filesystem_policy([str(proj)], [])
    finally:
        os.scandir = orig_scandir
        windows.LOCALAPPDATA = orig_localappdata
    denied_set = {os.path.normcase(p) for p in denied}
    check("windows: filesystem_policy still denies existing package folders and siblings",
          os.path.normcase(str(local / "Packages" / "sandbox.{old-guid}")) in denied_set
          and os.path.normcase(str(local / "uv")) in denied_set)
    check("windows: filesystem_policy keeps the way down to the container profile open",
          os.path.normcase(str(local)) not in denied_set
          and os.path.normcase(str(local / "Packages")) not in denied_set)

# --- host validation and conflict keys (both launchers)
for label, mod in (("linux", linux), ("windows", windows)):
    check(f"{label}: validate_hosts accepts plain names and wildcards",
          mod.validate_hosts(["example.com", "*.example.org", "a.b-c.d"], "t") is None)
    for bad in (["bad host"], ["https://example.com"], ["example.com:443"], [".example.com"],
                ["*"], ["*."], [""], ["exa\nmple.com"], [42], ["example.com."], ["*.example.org."]):
        check(f"{label}: validate_hosts refuses {bad[0]!r}",
              dies(lambda: mod.validate_hosts(bad, "t")))
    check(f"{label}: host_key folds case and trailing dots",
          mod.host_key("Example.COM.") == mod.host_key("example.com"))

# --- private_dirs: ".." must be a whole path component; the store must not overlap (linux)
with tempfile.TemporaryDirectory(prefix="agent-sandbox-private-test-") as tmp3:
    home = Path(tmp3)
    orig_home, orig_store = linux.HOME, linux.PRIVATE_STORE
    orig_env_home = os.environ.get("HOME")
    linux.HOME = str(home)
    linux.PRIVATE_STORE = home / ".cache" / "agent-sandbox" / "home"
    os.environ["HOME"] = str(home)  # expanduser() reads the environment, not the module global
    try:
        check("private_dirs accepts a normal path",
              linux.private_dirs(["~/cache"])[0][1] == str(home / "cache"))
        check("private_dirs accepts a dot-dot prefixed name inside home",
              linux.private_dirs(["~/..foo"])[0][1] == str(home / "..foo"))
        check("private_dirs refuses a path escaping home",
              dies(lambda: linux.private_dirs(["~/../escape"])))
        check("private_dirs refuses a path overlapping the private store",
              dies(lambda: linux.private_dirs(["~/.cache/agent-sandbox"])))
        check("private_dirs refuses the private store itself",
              dies(lambda: linux.private_dirs(["~/.cache/agent-sandbox/home"])))
    finally:
        linux.HOME, linux.PRIVATE_STORE = orig_home, orig_store
        if orig_env_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = orig_env_home

# --- gvisor_platform allowlist (linux)
check("linux: gvisor_platform refuses an unknown platform",
      dies(lambda: linux.gvisor_platform({"gvisor_platform": "bogus"})))
check("linux: gvisor_platform accepts kvm",
      linux.gvisor_platform({"gvisor_platform": "kvm"}) == "kvm")

# --- windows helpers: forward_rules address filtering, command_line quoting
import unittest.mock as mock

notes = []
rules, active = windows.forward_rules([{"target": "0.0.0.0:5432"}, {"target": "[::]:5432"}], "pinned", notes)
check("windows: forward_rules skips unspecified addresses",
      rules == [] and active == [] and sum("not a unicast" in n for n in notes) == 2)

with tempfile.TemporaryDirectory(prefix="agent-sandbox-cmdline-test-") as cmdtmp:
    with mock.patch.object(windows.shutil, "which", return_value=r"C:\tools\agent.cmd"):
        line = windows.command_line(["agent", "/c", "echo a&b", "100%"], cmdtmp)
    check("windows: command_line wraps the CRT-quoted line in a single outer pair",
          line == 'cmd.exe /d /v:off /s /c ""C:\\tools\\agent.cmd" "/c" "echo a&b" "100%""')
    with mock.patch.object(windows.shutil, "which", return_value=r"C:\tools\agent.exe"):
        exe_line = windows.command_line(["agent", "a b"], cmdtmp)
    check("windows: command_line leaves .exe targets to list2cmdline",
          exe_line == subprocess.list2cmdline([r"C:\tools\agent.exe", "a b"]))
    with mock.patch.object(windows.shutil, "which", return_value=os.path.join(cmdtmp, "agent.cmd")):
        check("windows: command_line refuses a binary resolved from the cwd",
              dies(lambda: windows.command_line(["agent"], cmdtmp)))
check("windows: _crt_quote escapes embedded quotes and trailing backslashes",
      windows._crt_quote('a"b') == '"a\\"b"' and windows._crt_quote("C:\\") == '"C:\\\\"')

print("FAIL" if failures else "all ok", f"({failures} failures)" if failures else "")
sys.exit(1 if failures else 0)
