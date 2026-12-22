"""Seccomp policy shared by both backends: one table, compiled two ways.

* bwrap: libseccomp (python3-seccomp) compiles it to BPF for `bwrap --seccomp`. libseccomp
  emits the architecture check and rejects x32 (bit 30) and i386 syscalls, the classic
  hand-written-filter bypass.
* gVisor: the same table as an OCI seccomp profile, enforced by the Sentry (`--oci-seccomp`).
  runsc separately confines its own host syscalls with built-in seccomp filters.

The list follows Flatpak's and Docker's default profiles, trimmed to what an unprivileged
coding agent never needs: kernel surfaces with a long CVE history (io_uring, bpf,
userfaultfd, perf, keyrings), namespace/mount creation (nested user namespaces are the
usual first step of a kernel exploit), debugging other processes, and terminal injection.
"""

import errno

EPERM, ENOSYS, EAFNOSUPPORT = errno.EPERM, errno.ENOSYS, errno.EAFNOSUPPORT

DENY = [
    # Namespace and mount manipulation.
    "unshare", "setns", "mount", "umount2", "pivot_root", "chroot",
    "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr",
    # Kernel attack surface.
    "bpf", "perf_event_open", "userfaultfd", "io_uring_setup", "io_uring_enter", "io_uring_register",
    "keyctl", "add_key", "request_key",
    # Debugging/inspecting other processes (breaks strace and gdb inside the sandbox).
    "ptrace", "process_vm_readv", "process_vm_writev", "kcmp",
    # pidfd_getfd duplicates a live fd from another process (e.g. the pre-seccomp proxy
    # bridges). It already requires ptrace access, but deny it so bridge protection never
    # depends on yama alone. pidfd_open stays allowed: alone it only enables signalling
    # (kill is allowed anyway), and Python's subprocess/asyncio use it for child management.
    "pidfd_getfd",
    # Host administration.
    "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module", "reboot",
    "swapon", "swapoff", "acct", "quotactl", "quotactl_fd", "syslog", "vhangup",
    "iopl", "ioperm", "modify_ldt", "uselib", "lookup_dcookie",
    "name_to_handle_at", "open_by_handle_at",
    # personality() switches the execution domain (PER_LINUX32 & friends); nothing an
    # unprivileged coding agent runs needs it. The read operation is denied with it:
    # libseccomp cannot express "deny unless arg == X" for both spellings of -1.
    "personality",
]

# clone3 passes flags in memory that seccomp cannot inspect; ENOSYS makes glibc fall back to
# clone, whose flags are checked below.
DENY_ENOSYS = ["clone3"]

# Rules with argument conditions: (syscall, errno, [(arg_index, mask, value)]).
# Each tuple is one rule; it matches when (arg & mask) == value. libseccomp and OCI both take
# the mask first (OCI: "value" = mask, "valueTwo" = expected value).
CLONE_NEW = {"NEWNS": 0x00020000, "NEWCGROUP": 0x02000000, "NEWUTS": 0x04000000, "NEWIPC": 0x08000000,
             "NEWUSER": 0x10000000, "NEWPID": 0x20000000, "NEWNET": 0x40000000}
U32 = 0xFFFFFFFF  # the kernel truncates ioctl requests and socket families to 32 bits
CONDITIONAL = [("clone", EPERM, [(0, flag, flag)]) for flag in CLONE_NEW.values()]
CONDITIONAL += [("ioctl", EPERM, [(1, U32, request)]) for request in (0x5412, 0x541C)]  # TIOCSTI, TIOCLINUX
# socket(): only AF_UNIX (1), AF_INET (2), AF_INET6 (10), AF_NETLINK (16). This blocks AF_VSOCK
# (WSL2's channel to Windows, not isolated by network namespaces), AF_PACKET, AF_ALG, etc.
ALLOWED_FAMILIES = {1, 2, 10, 16}
DENIED_FAMILIES = [f for f in range(0, 64) if f not in ALLOWED_FAMILIES]
CONDITIONAL += [("socket", EAFNOSUPPORT, [(0, U32, family)]) for family in DENIED_FAMILIES]
# socketpair() is restricted to AF_UNIX, the only family Linux supports for it (Node, Bun
# and Python use it for child-process pipes).
CONDITIONAL += [("socketpair", EAFNOSUPPORT, [(0, U32, family)]) for family in range(0, 64) if family != 1]
# Rules with a comparator other than MASKED_EQ: (syscall, errno, arg_index, op, value).
# Families above the known range are denied too, so an address family added by a future
# kernel is denied by default instead of falling through to the ALLOW default action.
CONDITIONAL_CMP = [("socket", EAFNOSUPPORT, 0, "GT", 63), ("socketpair", EAFNOSUPPORT, 0, "GT", 63)]

# Second filter, loaded by sandbox_init for the agent only, after it has started the proxy
# bridge (which needs a Unix socket): no socket(AF_UNIX), so no named or abstract Unix socket
# can be connected to or bound, including host sockets that happen to be in a mounted path
# (connect() ignores read-only mounts, and gVisor's --host-uds=open forwards to the host).
# socketpair() stays allowed: its sockets are anonymous, and Node, Bun and Python use it for
# child-process pipes.
AGENT_CONDITIONAL = [("socket", EPERM, [(0, U32, 1)])]  # AF_UNIX (= AF_LOCAL)


def compile_bpf(path: str, agent: bool = False) -> None:
    """Writes a BPF program: the main policy for `bwrap --seccomp FD`, or with agent=True the
    agent-only filter sandbox_init loads in both backends. Needs python3-seccomp."""
    import seccomp

    f = seccomp.SyscallFilter(defaction=seccomp.ALLOW)
    # Native architecture only: x32 and i386 syscalls get ENOSYS instead of evading the rules.
    f.set_attr(seccomp.Attr.ACT_BADARCH, seccomp.ERRNO(ENOSYS))
    for name in [] if agent else DENY:
        _add(f, seccomp.ERRNO(EPERM), name)
    for name in [] if agent else DENY_ENOSYS:
        _add(f, seccomp.ERRNO(ENOSYS), name)
    for name, err, conditions in AGENT_CONDITIONAL if agent else CONDITIONAL:
        _add(f, seccomp.ERRNO(err), name, *(seccomp.Arg(i, seccomp.MASKED_EQ, mask, value) for i, mask, value in conditions))
    if not agent:  # the agent filter stacks on the main one, which already carries these
        ops = {"GT": seccomp.GT, "NE": seccomp.NE, "EQ": seccomp.EQ,
               "GE": seccomp.GE, "LE": seccomp.LE, "LT": seccomp.LT}
        for name, err, index, op, value in CONDITIONAL_CMP:
            _add(f, seccomp.ERRNO(err), name, seccomp.Arg(index, ops[op], value))
    with open(path, "wb") as out:
        f.export_bpf(out)


def _add(f, action, name, *args) -> None:
    try:
        f.add_rule(action, name, *args)
    except (ValueError, RuntimeError):
        pass  # syscall does not exist on this architecture (e.g. iopl on arm64)


def user_notify_available() -> bool:
    """Can this process tree install a seccomp filter with a user-notification listener?

    gVisor's default systrap platform needs one per sandboxed process. On WSL2 the init
    process already holds a listener, so the kernel answers EBUSY and runsc panics with
    "failed to create a syscall thread"; runsc's own probe passes a NULL filter and gets
    EFAULT before that check, so it does not notice. Probed in a throwaway child.
    """
    import ctypes
    import os

    pid = os.fork()
    if pid == 0:
        code = 2
        try:
            code = 0 if install_listener_filter() >= 0 else 1
        finally:
            os._exit(code)
    return os.waitpid(pid, 0)[1] == 0


def install_listener_filter() -> int:
    """Installs an allow-all seccomp filter with FLAG_NEW_LISTENER on this process; returns
    the listener fd, or -1. Irreversible, so call it only in a throwaway process."""
    import ctypes
    import os

    libc = ctypes.CDLL(None, use_errno=True)
    allow = (ctypes.c_char * 8).from_buffer_copy((0x06).to_bytes(2, "little") + bytes(2) + (0x7FFF0000).to_bytes(4, "little"))

    class Prog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    prog = Prog(1, ctypes.addressof(allow))
    libc.prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
    sys_seccomp = {"x86_64": 317, "aarch64": 277}[os.uname().machine]
    return libc.syscall(sys_seccomp, 1, 8, ctypes.byref(prog))  # SET_MODE_FILTER, FLAG_NEW_LISTENER


def oci_profile(arch: str) -> dict:
    """The same policy as an OCI `linux.seccomp` object for runsc --oci-seccomp.

    gVisor ignores errnoRet and always returns EPERM. That would turn the clone3 ENOSYS rule
    into "threads cannot start" (glibc only falls back to clone on ENOSYS), so clone3 is left
    out here: namespaces inside gVisor are implemented by the Sentry, not the host kernel.
    """
    rules = [{"names": DENY, "action": "SCMP_ACT_ERRNO", "errnoRet": EPERM}]
    for name, err, conditions in CONDITIONAL:
        rules.append({
            "names": [name], "action": "SCMP_ACT_ERRNO", "errnoRet": err,
            "args": [{"index": i, "value": mask, "valueTwo": value, "op": "SCMP_CMP_MASKED_EQ"} for i, mask, value in conditions],
        })
    for name, err, index, op, value in CONDITIONAL_CMP:
        rules.append({
            "names": [name], "action": "SCMP_ACT_ERRNO", "errnoRet": err,
            "args": [{"index": index, "value": value, "op": f"SCMP_CMP_{op}"}],
        })
    return {"defaultAction": "SCMP_ACT_ALLOW", "architectures": [{"x86_64": "SCMP_ARCH_X86_64", "aarch64": "SCMP_ARCH_AARCH64"}[arch]], "syscalls": rules}
