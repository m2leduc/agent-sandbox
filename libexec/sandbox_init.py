#!/usr/bin/env python3
"""First process inside the sandbox (both backends).

1. Applies a Landlock ruleset when AGENT_SANDBOX_LANDLOCK=1 (bwrap backend; gVisor's
   kernel does not implement Landlock).
2. Starts a TCP->Unix relay 127.0.0.1:3128 -> /run/agent-sandbox/session/proxy.sock
   (skipped when the launcher exports AGENT_SANDBOX_NO_PROXY=1: empty allowlist)
   (pure Python, PR_SET_DUMPABLE=0, never execs) so HTTP(S)_PROXY-aware tools reach the
   host's Squid allowlist proxy. The sandbox has no other network route.
3. Loads a second seccomp filter that only the agent and its descendants get: no Unix
   sockets, so no host socket mounted into the sandbox can be reached. The bridge above,
   started before it, is the only process that can open one.
4. Execs the requested command (or supervises it when running as PID 1 under gVisor,
   because PID 1 ignores Ctrl-C by default).
"""

import ctypes
import json
import os
import select
import shutil
import signal
import socket
import stat
import sys
import time

SESSION_DIR = "/run/agent-sandbox/session"
# Tools agent-sandbox runs are looked up here only, never on PATH, which the user's shell
# setup or a project's tooling may have extended with directories an agent could write to.
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
PROXY_SOCKET = f"{SESSION_DIR}/proxy.sock"
PROXY_PORT = 3128

# include/uapi/linux/landlock.h. The syscall numbers are the same on x86_64 and arm64.
SYS_CREATE_RULESET, SYS_ADD_RULE, SYS_RESTRICT_SELF = 444, 445, 446
CREATE_RULESET_VERSION = 1
RULE_PATH_BENEATH, RULE_NET_PORT = 1, 2
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
FS_MAKE_CHAR, FS_MAKE_BLOCK = 1 << 6, 1 << 11
FS_TRUNCATE, FS_IOCTL_DEV = 1 << 14, 1 << 15
NET_CONNECT_TCP = 1 << 1
SCOPE_ABSTRACT_UNIX_SOCKET, SCOPE_SIGNAL = 1 << 0, 1 << 1
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
# prctl options for the relay: dumpable survives fork but is reset by execve (verified on the
# host kernel), which is why the relay never execs.
PR_SET_DUMPABLE, PR_SET_NAME = 4, 15

READ_EXEC = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
FILE_RIGHTS = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV


class RulesetAttr(ctypes.Structure):
    _fields_ = [("fs", ctypes.c_uint64), ("net", ctypes.c_uint64), ("scoped", ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


class NetPortAttr(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


libc = ctypes.CDLL(None, use_errno=True)


def _check(ret: int, what: str) -> int:
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")
    return ret


def landlock_abi() -> int:
    """Landlock ABI version supported by the running kernel, or 0 if unavailable."""
    ret = libc.syscall(SYS_CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(CREATE_RULESET_VERSION))
    return max(ret, 0)


class LandlockUnavailable(Exception):
    """Landlock is absent or too old (ABI < 2): skip it, bubblewrap still isolates."""


def apply_landlock(read_only: list[str], read_write: list[str], tcp_ports: list[int]) -> str:
    """Restricts this process and its descendants. Returns a one-line summary."""
    abi = landlock_abi()
    if abi < 2:
        # ABI 1 always denies renaming/linking across directories (git, npm and pip do that).
        raise LandlockUnavailable(f"Landlock ABI {abi} is unusable (need >= 2, i.e. Linux >= 5.19)")

    handled_fs = (1 << {2: 14, 3: 15, 4: 15}.get(abi, 16)) - 1
    attr = RulesetAttr(fs=handled_fs)
    size = 8
    if abi >= 4:  # TCP connect restrictions (Linux 6.7+)
        attr.net, size = NET_CONNECT_TCP, 16
    if abi >= 6:  # IPC scoping (Linux 6.12+)
        attr.scoped, size = SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL, 24
    ruleset = _check(libc.syscall(SYS_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(size), ctypes.c_uint32(0)), "landlock_create_ruleset")

    read_write_rights = handled_fs & ~(FS_MAKE_CHAR | FS_MAKE_BLOCK)
    for paths, rights in ((read_only, READ_EXEC), (read_write, read_write_rights)):
        for path in paths:
            try:
                fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            except FileNotFoundError:
                continue
            try:
                allowed = rights if stat.S_ISDIR(os.fstat(fd).st_mode) else rights & FILE_RIGHTS
                rule = PathBeneathAttr(allowed_access=allowed & handled_fs, parent_fd=fd)
                _check(libc.syscall(SYS_ADD_RULE, ruleset, RULE_PATH_BENEATH, ctypes.byref(rule), 0), f"landlock_add_rule({path})")
            finally:
                os.close(fd)

    if abi >= 4:
        for port in {PROXY_PORT, *tcp_ports}:
            rule = NetPortAttr(allowed_access=NET_CONNECT_TCP, port=port)
            _check(libc.syscall(SYS_ADD_RULE, ruleset, RULE_NET_PORT, ctypes.byref(rule), 0), f"landlock_add_rule(port {port})")

    _check(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "prctl(NO_NEW_PRIVS)")
    _check(libc.syscall(SYS_RESTRICT_SELF, ruleset, 0), "landlock_restrict_self")
    os.close(ruleset)
    net = "TCP connect limited to ports " + ",".join(map(str, sorted({PROXY_PORT, *tcp_ports}))) if abi >= 4 else "no TCP rules (ABI < 4)"
    return f"Landlock ABI {abi} enforced; {net}; IPC scoping {'on' if abi >= 6 else 'off (ABI < 6)'}"


def load_seccomp(path: str) -> None:
    """Adds a BPF filter (compiled on the host by seccomp_policy) to this process and its
    future children. Filters stack: the bwrap/OCI policy stays in force."""
    with open(path, "rb") as f:
        bpf = f.read()
    program = ctypes.create_string_buffer(bpf, len(bpf))
    prog = SockFprog(len(bpf) // 8, ctypes.addressof(program))
    _check(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "prctl(NO_NEW_PRIVS)")
    _check(libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0), "prctl(PR_SET_SECCOMP)")


def _relay(client: socket.socket, server: socket.socket) -> None:
    """Forward bytes both ways until both sides close; a half-close propagates."""
    pair = {client: server, server: client}
    reading = [client, server]
    while reading:
        readable, _, _ = select.select(reading, [], [])
        for s in readable:
            try:
                data = s.recv(65536)
            except OSError:
                data = b""
            if data:
                try:
                    pair[s].sendall(data)
                except OSError:
                    return
            else:
                # EOF: propagate the half-close and stop reading from this side.
                try:
                    pair[s].shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                reading.remove(s)
    client.close()
    server.close()


MAX_RELAY_CHILDREN = 64  # concurrent connection relays; excess connections are dropped


def _serve(port: int, sock: str) -> None:
    """Accept TCP connections and relay each to the Unix socket, one forked child per
    connection (children inherit PR_SET_DUMPABLE=0 through fork), capped at
    MAX_RELAY_CHILDREN concurrent relays so a connection loop from inside the sandbox cannot
    fork-bomb the host's memory (PIDs are namespaced, memory is not). Exited children are
    reaped with waitpid on each accept — SIGCHLD stays at its default so waitpid works — and
    connections beyond the cap are dropped, not queued."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)
    children: set[int] = set()
    while True:
        client, _ = listener.accept()
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if pid == 0:
                break
            children.discard(pid)
        if len(children) >= MAX_RELAY_CHILDREN:
            client.close()  # at the cap: drop rather than fork without bound
            continue
        try:
            pid = os.fork()
        except OSError:
            # RLIMIT_NPROC or similar: drop this one connection, keep the relay alive.
            client.close()
            continue
        if pid == 0:
            try:
                listener.close()
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.connect(sock)
                _relay(client, server)
            except OSError:
                pass
            os._exit(0)
        children.add(pid)
        client.close()


def start_bridge(port: int, sock: str, label: str = "proxy") -> None:
    """TCP 127.0.0.1:<port> -> unix:<sock> relay. Double-forked so it is reparented to the
    sandbox's init instead of becoming a stray child of the agent.

    The relay is pure Python and never execs: it sets PR_SET_DUMPABLE=0, which survives
    (execve resets the flag, so an exec'd socat cannot be protected this way) and makes
    /proc/<pid>/mem and pidfd_getfd require CAP_SYS_PTRACE even when yama ptrace_scope=0 —
    the agent cannot hijack the bridge to regain socket(AF_UNIX). It also calls setsid(), so
    a terminal Ctrl-C (SIGINT to the foreground process group) cannot kill it mid-session.
    The process name is set to "as-relay" so ps and the smoke test can identify it."""
    if os.fork() == 0:
        if os.fork() == 0:
            try:
                os.setsid()  # own session: terminal signals must not reach the relay
                _check(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0), "prctl(SET_DUMPABLE)")
                libc.prctl(PR_SET_NAME, ctypes.c_char_p(b"as-relay"), 0, 0, 0)
            except OSError as e:
                # Loud, before stderr is silenced: a bridge that cannot protect itself must
                # not start silently.
                print(f"agent-sandbox: {label} relay refused to start: {e}", file=sys.stderr)
                os._exit(1)
            # stderr too: relay errors must not land in the agent's TUI. Squid's access log
            # records connections.
            devnull = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(devnull, fd)
            if devnull > 2:
                os.close(devnull)  # don't leak the extra fd into every forked relay
            _serve(port, sock)
            os._exit(0)
        os._exit(0)
    os.wait()
    for _ in range(200):  # don't exec the agent before the bridge accepts connections
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            return
        except OSError:
            time.sleep(0.01)
    sys.exit(f"agent-sandbox: {label} relay did not start")


def run_as_pid1(argv: list[str]) -> None:
    """Under gVisor the command would be PID 1 and ignore Ctrl-C; keep a tiny reaper instead."""
    child = os.fork()
    if child == 0:
        os.execvp(argv[0], argv)
    for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP):
        signal.signal(sig, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, lambda *_: os.kill(child, signal.SIGTERM))
    while True:
        pid, status = os.wait()
        if pid == child:
            code = os.waitstatus_to_exitcode(status)
            # Shell convention: killed by signal N exits 128+N. waitstatus_to_exitcode
            # returns -N, and "% 256" would map it to 256-N instead.
            sys.exit(128 - code if code < 0 else code)


def main() -> None:
    argv = sys.argv[1:] or [os.environ.get("SHELL", "/bin/bash")]
    # JSON lists, not os.pathsep-joined: a path containing ':' must not split into two rules.
    read_only = json.loads(os.environ.pop("AGENT_SANDBOX_LANDLOCK_RO", "[]"))
    read_write = json.loads(os.environ.pop("AGENT_SANDBOX_LANDLOCK_RW", "[]"))
    ports = [int(p) for p in json.loads(os.environ.pop("AGENT_SANDBOX_LANDLOCK_PORTS", "[]"))]
    forwards = json.loads(os.environ.pop("AGENT_SANDBOX_FORWARDS", "[]"))

    landlock_failed = None
    if os.environ.pop("AGENT_SANDBOX_LANDLOCK", "") == "1":
        try:
            summary = apply_landlock(read_only, read_write, ports)
        except LandlockUnavailable as e:
            summary = f"Landlock not applied ({e}); bubblewrap isolation still applies"
        except OSError as e:
            # Fail closed: a Landlock setup that errors must not silently degrade the session.
            summary = f"FAILED to apply ({e}); the agent was not started"
            landlock_failed = e
        os.environ["AGENT_SANDBOX_LANDLOCK_STATUS"] = summary
        if os.environ.get("AGENT_SANDBOX_VERBOSE") == "1":
            print(f"agent-sandbox: {summary}", file=sys.stderr)
        # The launcher puts this in the exit report; printing it here would be wiped by a TUI.
        status_fd = os.environ.pop("AGENT_SANDBOX_STATUS_FD", "")
        if status_fd.isdigit():
            os.write(int(status_fd), json.dumps({"landlock": summary}).encode())
            os.close(int(status_fd))
        if landlock_failed is not None:
            sys.exit(f"agent-sandbox: Landlock failed to apply: {landlock_failed}\n"
                     "refusing to start the agent without it (set landlock = false in the "
                     "config to opt out)")

    if not shutil.which(argv[0]):
        sys.exit(f"agent-sandbox: command not found inside the sandbox: {argv[0]} (is its directory listed in read_only?)")
    if os.environ.pop("AGENT_SANDBOX_NO_PROXY", "") != "1":
        start_bridge(PROXY_PORT, PROXY_SOCKET, "proxy")
    for port, sock in forwards:
        start_bridge(int(port), sock, f"forward :{port}")
    try:
        load_seccomp(os.environ.pop("AGENT_SANDBOX_AGENT_SECCOMP"))
    except (KeyError, OSError) as e:  # fail closed: never start the agent without it
        sys.exit(f"agent-sandbox: could not load the agent's seccomp filter: {e!r}")
    if os.getpid() == 1:
        run_as_pid1(argv)
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    main()
