"""Unit tests for the seccomp policy in libexec/seccomp_policy.py:

  python3 tests/seccomp-checks.py

Checks the OCI profile structure, then — when python3-seccomp is installed — compiles the
BPF, loads it in a throwaway child (seccomp filters stack, so this cannot weaken the
calling process) and probes the rules live. Probes for unknown socket families also pass on
kernels that reject those families natively; the probes that matter here are that the
filter compiles and loads, that allowed families keep working, and that personality is
denied (the kernel allows it without the filter).
"""

import ctypes
import errno
import json
import os
import socket
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "libexec"))
import seccomp_policy

failures = 0


def check(name, ok):
    global failures
    print(("ok   " if ok else "FAIL ") + name)
    failures += 0 if ok else 1


def finish():
    print("FAIL" if failures else "all ok", f"({failures} failures)" if failures else "")
    sys.exit(1 if failures else 0)


# --- OCI profile carries the same rules (structure only, no libseccomp needed)
prof = seccomp_policy.oci_profile("x86_64")
names = set()
gt = []
masked = set()
for rule in prof["syscalls"]:
    names.update(rule["names"])
    for a in rule.get("args", []):
        if a["op"] == "SCMP_CMP_GT":
            gt.append((tuple(rule["names"]), a["index"], a["value"]))
        elif a["op"] == "SCMP_CMP_MASKED_EQ":
            masked.add(tuple(rule["names"]))
check("OCI profile denies personality", "personality" in names)
check("OCI profile denies socket families above 63",
      any("socket" in n and i == 0 and v == 63 for n, i, v in gt))
check("OCI profile denies socketpair families above 63",
      any("socketpair" in n and i == 0 and v == 63 for n, i, v in gt))
check("OCI profile restricts socketpair families below 64", ("socketpair",) in masked)
check("OCI profile default action is ALLOW", prof["defaultAction"] == "SCMP_ACT_ALLOW")

# --- live BPF probes
try:
    import seccomp  # noqa: F401
except ImportError:
    print("skip live probes: python3-seccomp is not installed")
    finish()

with tempfile.TemporaryDirectory(prefix="agent-sandbox-seccomp-test-") as tmp:
    tmp = Path(tmp)
    main_bpf = tmp / "main.bpf"
    seccomp_policy.compile_bpf(str(main_bpf))
    agent_bpf = tmp / "agent.bpf"
    seccomp_policy.compile_bpf(str(agent_bpf), agent=True)
    check("main and agent filters compile",
          main_bpf.stat().st_size > 0 and agent_bpf.stat().st_size > 0)

    results_path = tmp / "results.json"
    pid = os.fork()
    if pid == 0:
        # Child: load the compiled main filter and probe live. Filters stack with whatever
        # the test process already runs under, so this cannot weaken anything.
        libc = ctypes.CDLL(None, use_errno=True)
        data = main_bpf.read_bytes()
        buf = ctypes.create_string_buffer(data, len(data))

        class Prog(ctypes.Structure):
            _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

        prog = Prog(len(data) // 8, ctypes.addressof(buf))
        libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
        if libc.prctl(22, 2, ctypes.byref(prog), 0, 0) != 0:  # PR_SET_SECCOMP, MODE_FILTER
            os._exit(2)

        def probe(fn, *args):
            ctypes.set_errno(0)
            ret = fn(*args)
            return ret, ctypes.get_errno()

        results = {}

        def denied(name, errnos, fn, *args):
            ret, e = probe(fn, *args)
            results[name] = ret == -1 and e in errnos

        def allowed(name, fn, *args):
            ret, _ = probe(fn, *args)
            results[name] = ret >= 0
            if ret >= 0:
                os.close(ret)

        ea = (errno.EAFNOSUPPORT, errno.EPERM)
        denied("socket family 70 denied", ea, libc.socket, 70, socket.SOCK_STREAM, 0)
        denied("socket family 0xFFFFFFFF denied", ea, libc.socket, 0xFFFFFFFF, socket.SOCK_STREAM, 0)
        denied("socket AF_VSOCK denied", ea, libc.socket, 40, socket.SOCK_STREAM, 0)
        allowed("socket AF_INET allowed", libc.socket, socket.AF_INET, socket.SOCK_STREAM, 0)

        sv = (ctypes.c_int * 2)()

        def socketpair(family):
            ctypes.set_errno(0)
            ret = libc.socketpair(family, socket.SOCK_STREAM, 0, sv)
            return ret, ctypes.get_errno()

        ret, e = socketpair(socket.AF_INET)
        results["socketpair AF_INET denied"] = ret == -1 and e in ea
        ret, e = socketpair(70)
        results["socketpair family 70 denied"] = ret == -1 and e in ea
        ret, e = socketpair(socket.AF_UNIX)
        results["socketpair AF_UNIX allowed"] = ret == 0
        if ret == 0:
            os.close(sv[0])
            os.close(sv[1])
        denied("personality set denied", (errno.EPERM,), libc.personality, 0x0008)
        denied("personality get denied", (errno.EPERM,), libc.personality, 0xFFFFFFFF)

        results_path.write_text(json.dumps(results))
        os._exit(0)

    _, status = os.waitpid(pid, 0)
    check("compiled filter loads in a child",
          os.waitstatus_to_exitcode(status) == 0 and results_path.exists())
    if results_path.exists():
        for name, ok in sorted(json.loads(results_path.read_text()).items()):
            check(f"live probe: {name}", ok)

finish()
