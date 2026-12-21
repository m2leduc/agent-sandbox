"""Regression test for unshare_hardlinks() in bin/agent-sandbox (Linux launcher).

  python3 tests/unshare-hardlinks.py

Covers the sandbox-escape fixed in this file: the old code copied hard-linked files to the
predictable name "<file>.agent-sandbox-copy" with shutil.copy2, which follows symlinks — a
process from an earlier sandboxed session could plant a symlink with that name pointing at
any host file writable by the user, and the next launch overwrote that file on the host.
"""

import importlib.machinery
import importlib.util
import os
import stat
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("launcher", str(REPO / "bin" / "agent-sandbox"))
spec = importlib.util.spec_from_loader("launcher", loader)
launcher = importlib.util.module_from_spec(spec)
loader.exec_module(launcher)

failures = 0


def check(name: str, ok: bool) -> None:
    global failures
    print(("ok   " if ok else "FAIL ") + name)
    failures += 0 if ok else 1


def build_tree(root: Path) -> None:
    (root / "sub").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "sub" / "nested").mkdir()
    (root / "sub" / "nested" / ".git").mkdir()


def link_pair(directory: Path, name: str, content: str) -> tuple[Path, Path]:
    """A regular file with st_nlink > 1, the way a venv linked to a cache looks."""
    a, b = directory / name, directory / (name + "-link")
    a.write_text(content)
    os.link(a, b)
    return a, b


with tempfile.TemporaryDirectory(prefix="agent-sandbox-unshare-test-") as tmp:
    tmp = Path(tmp)
    project, grant, outside = tmp / "project", tmp / "grant", tmp / "outside"
    for d in (project, grant, outside):
        d.mkdir()
        build_tree(d)

    # --- normal operation: hard-linked files are replaced with independent copies
    a, b = link_pair(project, "venv-file", "payload\n")
    os.chmod(a, 0o741)
    os.utime(a, ns=(1_000_000_000, 2_000_000_000))
    outside_file = outside / "cache-file"
    os.link(a, outside_file)  # the host file the link protects (e.g. uv's cache)
    before_inode = a.stat().st_ino

    # --- the attack: a symlink at the old predictable destination name
    victim = outside / "victim-host-file"
    victim.write_text("ORIGINAL HOST CONTENT\n")
    os.symlink(victim, project / "venv-file.agent-sandbox-copy")

    # --- .git directories read-only inside must not be walked (project + grant roots)
    git_a, _ = link_pair(project / ".git", "git-object", "git\n")
    grant_git_a, _ = link_pair(grant / ".git", "git-object", "git\n")
    git_inode, grant_git_inode = git_a.stat().st_ino, grant_git_a.stat().st_ino
    # a nested repository's .git is writable inside, so it must still be unshared
    nested_a, nested_b = link_pair(project / "sub" / "nested" / ".git", "git-object", "git\n")

    copied = launcher.unshare_hardlinks(str(project), frozenset({str(project / ".git"), str(grant / ".git")}))
    copied += launcher.unshare_hardlinks(str(grant), frozenset({str(project / ".git"), str(grant / ".git")}))

    check("hard-linked file was unshared", a.stat().st_ino != before_inode and b.stat().st_ino != before_inode)
    check("unshared copy kept the content", a.read_text() == "payload\n" and b.read_text() == "payload\n")
    check("unshared copy kept the mode", stat.S_IMODE(a.stat().st_mode) == 0o741)
    check("unshared copy kept the timestamps", a.stat().st_mtime_ns == 2_000_000_000)
    check("host link target untouched", outside_file.read_text() == "payload\n" and outside_file.stat().st_ino == before_inode)
    check("no stray temp files left behind",
          not [p for p in project.rglob("*") if ".agent-sandbox-copy-" in p.name])

    check("ATTACK: symlink at old fixed name did not overwrite the host file",
          victim.read_text() == "ORIGINAL HOST CONTENT\n")
    check("ATTACK: planted symlink was not consumed", (project / "venv-file.agent-sandbox-copy").is_symlink())

    check("project/.git not walked (read-only inside)", git_a.stat().st_ino == git_inode)
    check("grant/.git not walked (read-only inside)", grant_git_a.stat().st_ino == grant_git_inode)
    check("nested repo .git still unshared (writable inside)", nested_a.stat().st_ino != nested_b.stat().st_ino)
    check("counts only the files actually replaced", copied == 3)  # venv-file, venv-file-link, nested git-object

    # --- a symlinked source is never read through (lstat skips it; O_NOFOLLOW backs it up)
    target = outside / "source-target"
    target.write_text("secret\n")
    os.symlink(target, project / "sub" / "sneaky")
    os.link(target, project / "sub" / "sneaky-link")  # gives the target nlink > 1
    launcher.unshare_hardlinks(str(project), frozenset())
    check("symlink source not followed", (project / "sub" / "sneaky").is_symlink() and target.read_text() == "secret\n")

print("FAIL" if failures else "all ok", f"({failures} failures)" if failures else "")
sys.exit(1 if failures else 0)
