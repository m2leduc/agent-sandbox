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
import sys
import tempfile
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

print("FAIL" if failures else "all ok", f"({failures} failures)" if failures else "")
sys.exit(1 if failures else 0)
