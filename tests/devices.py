"""Device allowlist checks through the launcher, using /dev/zero and /dev/pts/ptmx.

Run /usr/bin/python3 tests/devices.py. Needs the same Linux packages as smoke.sh,
working unprivileged bwrap and Landlock, but no internet access or root privileges.
"""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


class Devices(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="agent-sandbox-devices-")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.project = self.work / "project"
        self.project.mkdir()
        subprocess.run(["git", "init", "-q", str(self.project)], check=True)
        self.config = self.work / "config.toml"
        self.env = dict(os.environ, AGENT_SANDBOX_CONFIG=str(self.config), XDG_STATE_HOME=str(self.work / "state"))
        self.ptys = [os.openpty(), os.openpty()]
        for pair in self.ptys:
            for fd in pair:
                self.addCleanup(os.close, fd)
        self.device, self.unlisted = [os.ttyname(slave) for _, slave in self.ptys]

    def launch(self, config, code="print('AGENT-RAN')", options=(), windows=False):
        values = dict(projects=[str(self.project)], pass_env=[], **config)
        self.config.write_text("".join(f"{key} = {json.dumps(value)}\n" for key, value in values.items()))
        launcher = [str(REPO / "bin" / "agent-sandbox")]
        if windows:
            # Exercise Windows' pre-launch rejection on Linux without requiring MXC.
            launcher = ["/usr/bin/python3", "-c",
                        f"import sys; sys.path.insert(0, {str(REPO / 'libexec')!r}); "
                        "import agent_sandbox_win; agent_sandbox_win.run(sys.argv[1:])"]
        return subprocess.run([*launcher, *options, "--", "/usr/bin/python3", "-c", code],
                              cwd=self.project, env=self.env, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=30)

    def rejected(self, config, message, **kwargs):
        result = self.launch(config, **kwargs)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("AGENT-RAN", result.stdout)

    def test_invalid_entries(self):
        regular = self.project / "regular"
        regular.touch()
        fifo = self.project / "fifo"
        os.mkfifo(fifo)
        alias = self.work / "alias"
        alias.symlink_to(self.device)
        for value in (self.device, [17], False, {}):
            with self.subTest(value=value):
                self.rejected({"devices": value}, "devices must be an array")
        for path, message in (
            (str(self.work / "missing"), "is unavailable"),
            ("/dev", "must be a character or block device"),
            (str(regular), "must be a character or block device"),
            (str(fifo), "must be a character or block device"),
            ("dev/null", "must be an absolute, canonical path"),
            ("", "must be an absolute, canonical path"),
            (str(alias), "must be an absolute, canonical path"),
            ("/dev/../dev/null", "must be an absolute, canonical path"),
            ("/dev/bad:name", "is unavailable"),  # ':' is legal now that Landlock lists are JSON
            ("/dev/bad\0name", "must be an absolute, canonical path"),
        ):
            with self.subTest(path=path):
                self.rejected({"devices": [path]}, message)

    def test_conflicting_path_policies(self):
        alias = self.work / "dev-alias"
        alias.symlink_to("/dev", target_is_directory=True)
        for policy in ("read_only", "read_write", "private"):
            for path in (self.device, "/dev", str(alias)):
                with self.subTest(policy=policy, path=path):
                    self.rejected({"devices": [self.device], policy: [path]}, f"overlaps {policy} path")

    def test_unsupported_backends_and_cli_override(self):
        self.rejected({"devices": [self.device], "backend": "gvisor"}, 'only with backend = "bwrap"')
        self.rejected({"devices": [self.device], "backend": "bwrap"}, 'only with backend = "bwrap"',
                      options=["--backend", "gvisor"])
        self.rejected({"devices": [self.device]}, "not Windows MXC", windows=True)

    def test_default_device_isolation(self):
        host_ptmx = os.stat('/dev/pts/ptmx')
        for config in ({}, {"devices": []}):
            with self.subTest(config=config):
                result = self.launch(config, f"""
import os
assert not os.path.exists({self.device!r})
assert not os.path.exists({self.unlisted!r})
ptmx = os.stat('/dev/pts/ptmx')
assert (ptmx.st_dev, ptmx.st_ino) != {(host_ptmx.st_dev, host_ptmx.st_ino)!r}
with open('/dev/zero', 'rb', buffering=0) as f:
    assert f.read(4) == bytes(4)
print('DEFAULT-ISOLATED')
""")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "DEFAULT-ISOLATED")

    def test_exact_device_access(self):
        # bwrap already binds host /dev/zero by default. Its ptmx, however, belongs to
        # a new devpts filesystem: identity here proves the host device was passed in.
        # Only stat ptmx: the host may intentionally give it mode 000 (as in this orb).
        host_ptmx = os.stat('/dev/pts/ptmx')
        result = self.launch({"devices": ['/dev/zero', '/dev/pts/ptmx'], "backend": "gvisor",
                              "read_only": ['/dev/zero-neighbor']}, f"""
import errno, fcntl, os
assert 'enforced' in os.environ['AGENT_SANDBOX_LANDLOCK_STATUS']
assert not os.path.exists({self.device!r})
assert not os.path.exists({self.unlisted!r})
ptmx = os.stat('/dev/pts/ptmx')
assert (ptmx.st_dev, ptmx.st_ino) == {(host_ptmx.st_dev, host_ptmx.st_ino)!r}
fd = os.open('/dev/zero', os.O_RDWR)
assert os.read(fd, 7) == bytes(7)
assert os.write(fd, b'device-passthrough') == 18
try:
    fcntl.ioctl(fd, 0x5412, b'x')  # TIOCSTI stays blocked by seccomp.
except OSError as e:
    assert e.errno == errno.EPERM
else:
    raise AssertionError('device opt-in bypassed seccomp')
os.close(fd)
try:
    open('/run/device-policy-escape', 'w')
except PermissionError:
    pass
else:
    raise AssertionError('Landlock allowed a write outside its allowlist')
try:
    open('.git/config', 'w')
except OSError as e:
    assert e.errno in (errno.EROFS, errno.EACCES)
else:
    raise AssertionError('git metadata became writable')
print('DEVICE-ACCESS-OK')
""", options=["--backend", "bwrap"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "DEVICE-ACCESS-OK")


if __name__ == "__main__":
    unittest.main(verbosity=2)
