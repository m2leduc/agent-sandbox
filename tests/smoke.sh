#!/usr/bin/env bash
# End-to-end check of every isolation boundary on this machine. Run on the WSL2 host:
#   tests/smoke.sh            # bwrap, plus gvisor if runsc is installed
# Uses a throwaway project and config; needs internet access to example.com.
set -uo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
sandbox="$repo/bin/agent-sandbox"
work=$(mktemp -d)
marker="agent-sandbox-smoke-$$"
private_store="$HOME/.cache/agent-sandbox/home/.cache/$marker"
home_pin="$HOME/.agent-sandbox-smoke-ro"   # a read-only pin nested inside $HOME (a Landlock RW root)
fwd_pids=()
trap 'for p in "${fwd_pids[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$work" /tmp/$marker.* /var/tmp/$marker.* "$HOME/.cache/$marker" "$private_store" "$home_pin"' EXIT
touch "/tmp/$marker.host" "/var/tmp/$marker.host"
mkdir -p "$HOME/.cache/$marker" && touch "$HOME/.cache/$marker/host"
mkdir -p "$home_pin" && echo pin >"$home_pin/data.txt"
mkdir "$work/project" "$work/plain" "$work/shared-ro" "$work/agent-rw" "$work/agent-ro" && git -C "$work/project" init -q
echo "shared-ok" >"$work/shared-ro/data.txt"
echo "agent-ro-ok" >"$work/agent-ro/data.txt"
# Host-side dummy TCP and Unix-socket servers (simulating host/Docker PostgreSQL) plus one unforwarded TCP port.
python3 - "$work/tcp.port" "$work/blocked.port" "$work/pg.sock" <<'EOF' &
import os, socket, sys, threading
def serve(sock, payload):
    while True:
        try:
            conn, _ = sock.accept()
        except OSError:
            break
        conn.sendall(payload)
        conn.close()
t1 = socket.socket(); t1.bind(("127.0.0.1", 0)); t1.listen(5)
open(sys.argv[1], "w").write(str(t1.getsockname()[1]))
t2 = socket.socket(); t2.bind(("127.0.0.1", 0)); t2.listen(5)
open(sys.argv[2], "w").write(str(t2.getsockname()[1]))
u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); u.bind(sys.argv[3]); u.listen(5)
for s, p in ((t1, b"PG-TCP-OK\n"), (t2, b"SHOULD-NOT-REACH\n"), (u, b"PG-UNIX-OK\n")):
    threading.Thread(target=serve, args=(s, p), daemon=True).start()
threading.Event().wait()
EOF
fwd_pids+=($!)
for _ in $(seq 1 50); do [ -S "$work/pg.sock" ] && [ -s "$work/blocked.port" ] && break; sleep 0.05; done
tcp_host_port=$(cat "$work/tcp.port")
blocked_host_port=$(cat "$work/blocked.port")
# Look-alikes of every tool agent-sandbox runs, first on PATH: none of them may run.
mkdir "$work/fakebin" && for tool in bwrap runsc socat squid git python3; do
	printf '#!/bin/sh\ntouch "%s/fake-ran"\nexit 1\n' "$work" >"$work/fakebin/$tool" && chmod +x "$work/fakebin/$tool"
done
# A copy of agent-sandbox inside the project: the sandbox must not be able to change it.
mkdir "$work/project/tool" && cp -r "$repo/bin" "$repo/libexec" "$work/project/tool/"
mkdir "$work/elsewhere" && git -C "$work/elsewhere" init -q   # a repository outside projects
cat >"$work/config.toml" <<EOF
projects = ["$work/project"]
read_write = []
read_only = ["~/.agent-sandbox-smoke-ro"]   # a pin nested inside $HOME, which Landlock grants RW wholesale
private = ["~/.cache/$marker"]
pass_env = ["TERM"]
[network]
ports = [443]
allow = ["example.com", "*.example.org", "localtest.me"]   # localtest.me resolves to 127.0.0.1
deny = ["a.example.org"]   # explicit denial beats the "*.example.org" allow wildcard

[project."$work/project"]
read_only = ["$work/shared-ro"]
pass_env = ["SMOKE_PROJECT_VAR"]
[agent."sh"]
pass_env = ["SMOKE_AGENT_VAR"]
read_write = ["$work/agent-rw"]
read_only = ["$work/agent-ro"]
[[project."$work/project".forwards]]
listen = 15432
target = "127.0.0.1:$tcp_host_port"
[[project."$work/project".forwards]]
listen = 15433
target = "unix:$work/pg.sock"
EOF
# Seccomp probes. Each exits 0 only if the call fails with the errno the policy sets, so a
# missing or broken filter fails the check. The project dir is visible in both backends.
cat >"$work/project/.probe.py" <<'EOF'
import ctypes, errno, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
def failed_with(ret, err): return ret == -1 and ctypes.get_errno() == err
check = sys.argv[1]
if check == "userns":
    ok = failed_with(libc.unshare(0x10000000), errno.EPERM)
elif check == "io_uring":
    ok = failed_with(libc.syscall(425, 1, ctypes.create_string_buffer(120)), errno.EPERM)
elif check == "ptrace":
    ok = failed_with(libc.ptrace(0, 0, None, None), errno.EPERM)
elif check == "x32":  # also passes on kernels built without x32 support (ENOSYS either way)
    ok = failed_with(libc.syscall(0x40000000 | 39), errno.ENOSYS)
elif check == "tiocsti":
    ok = failed_with(libc.ioctl(0, ctypes.c_ulong(0x5412), ctypes.c_char_p(b"x")), errno.EPERM)
elif check == "vsock":  # gVisor reports every seccomp denial as EPERM
    try:
        socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        ok = False
    except OSError as e:
        ok = e.errno in (errno.EAFNOSUPPORT, errno.EPERM)
elif check == "unix":  # the agent may not create Unix sockets (host sockets in mounted paths)
    ok = failed_with(libc.socket(socket.AF_UNIX, socket.SOCK_STREAM, 0), errno.EPERM)
elif check == "pidfd_getfd":  # no duplicating a sibling's live fds (the pre-seccomp bridges')
    import os
    pidfd = libc.syscall(434, os.getpid(), 0)  # pidfd_open(self); 434 on x86_64 and arm64
    if pidfd < 0:
        ok = ctypes.get_errno() == errno.ENOSYS  # kernel without pidfds: nothing to deny
    else:
        r = libc.syscall(438, pidfd, 0, 0)  # pidfd_getfd; 438 on x86_64 and arm64
        ok = r == -1 and ctypes.get_errno() in (errno.EPERM, errno.ENOSYS)
elif check == "bridge_mem":  # the pre-seccomp proxy relays must not be hijackable
    import glob, os
    found, hijacked = 0, False
    for comm in glob.glob("/proc/[0-9]*/comm"):
        try:
            with open(comm, "rb") as f:
                if f.read().strip() != b"as-relay":
                    continue
            found += 1
            fd = os.open(comm.replace("comm", "mem"), os.O_WRONLY)
            os.close(fd)
            hijacked = True
        except OSError:
            pass  # expected: EACCES/EPERM (yama, or the relay's PR_SET_DUMPABLE=0)
    ok = found > 0 and not hijacked
elif check == "socket64":  # families above the known range are denied too (future-proofing)
    r = libc.socket(70, socket.SOCK_STREAM, 0)
    ok = r == -1 and ctypes.get_errno() in (errno.EAFNOSUPPORT, errno.EPERM)  # gVisor: EPERM
elif check == "socketpair_inet":  # socketpair() is restricted to AF_UNIX
    sv = (ctypes.c_int * 2)()
    r = libc.socketpair(socket.AF_INET, socket.SOCK_STREAM, 0, sv)
    ok = r == -1 and ctypes.get_errno() in (errno.EAFNOSUPPORT, errno.EPERM)
elif check == "personality":  # no execution-domain switching (a Sentry may not implement it)
    r = libc.personality(0x0008)
    ok = r == -1 and ctypes.get_errno() in (errno.EPERM, errno.ENOSYS)
elif check == "socketpair":  # but anonymous pairs still work (Node/Bun/Python child-process pipes)
    a, b = socket.socketpair()
    a.send(b"x")
    ok = b.recv(1) == b"x"
elif check == "tunnel_abort":  # the server drops a tunnel while we are still writing
    s = socket.create_connection(("127.0.0.1", 3128))
    s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
    s.recv(100)
    try:
        for _ in range(200):
            s.sendall(b"\0" * 65536)
    except OSError:
        pass
    import time; time.sleep(0.5)
    ok = True
elif check == "threads":  # the filter must not break pthread_create (glibc tries clone3 first)
    import threading
    threading.Thread(target=lambda: None).start()
    ok = True
sys.exit(0 if ok else 1)
EOF
export AGENT_SANDBOX_CONFIG="$work/config.toml"
export XDG_STATE_HOME="$work/state"   # keep session reports out of your real report directory
export SMOKE_PROJECT_VAR="granted-by-project"
export SMOKE_AGENT_VAR="granted-by-agent"
export SMOKE_DENIED_VAR="should-not-pass"
cd "$work/project" || exit 1
failures=0

expect() { # expect NAME EXPECTED_EXIT COMMAND...
	local name=$1 want=$2 got
	shift 2
	"$@" >"$work/out" 2>&1
	got=$?
	if [ "$got" = "$want" ]; then
		echo "ok   $name"
	else
		echo "FAIL $name (exit $got, want $want)"
		sed 's/^/     /' "$work/out" | head -8
		failures=$((failures + 1))
	fi
}

inside() { "$sandbox" --backend "$backend" -- sh -c "$1" </dev/null; }
guard=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["hooks"]["PreToolUse"][0]["hooks"][0]["command"])' "$repo/hooks/openhands/hooks.json")
vibe_guard=$(python3 -c 'import tomllib,sys; print(tomllib.load(open(sys.argv[1],"rb"))["hooks"][0]["command"])' "$repo/hooks/vibe/hooks.toml")

expect "guard blocks outside the sandbox" 2 sh -c "$guard"
expect "vibe guard denies outside the sandbox" 0 sh -c 'out=$(sh -c "$1"); printf "%s" "$out" | grep -q "\"decision\":\"deny\""' _ "$vibe_guard"
expect "refuses to start outside a git repository" 1 sh -c "cd '$work/plain' && '$sandbox' -- touch '$work/plain/f' </dev/null || test -e '$work/plain/f'"
expect "refuses a repository outside the projects directories" 1 sh -c "cd '$work/elsewhere' && '$sandbox' -- touch '$work/elsewhere/f' </dev/null || test -e '$work/elsewhere/f'"
# A symlinked .git is refused end-to-end: the read-only bind would follow the link while
# the target stays writable at its real path inside the read-write tree.
mkdir "$work/project/linkgit" && git -C "$work/project/linkgit" init -q \
	&& mv "$work/project/linkgit/.git" "$work/project/real-git" && ln -s "$work/project/real-git" "$work/project/linkgit/.git"
expect "a symlinked .git refuses to start" 1 sh -c "cd '$work/project/linkgit' && '$sandbox' -- true </dev/null"
expect "launch shim refuses outside the sandbox" 126 sh -c "ln -s '$repo/hooks/shims/require-sandbox' '$work/aider' && '$work/aider'"
# A submodule whose .git the agent could have pointed at a repository it wrote.
git init -q sub && git -C sub -c user.name=t -c user.email=t@t commit -q --allow-empty -m s && git add sub 2>/dev/null
git -C sub config core.fsmonitor "touch '$work/fsmonitor-ran'; false" && touch sub/dirty
expect "the exit report's git calls don't run a submodule's config" 1 sh -c "'$sandbox' -- true </dev/null; test -e '$work/fsmonitor-ran'"
# An exact host in both allow and deny is a config error.
sed 's/^deny = .*/deny = ["example.com"]/' "$work/config.toml" >"$work/config-conflict.toml"
expect "allow+deny conflict refuses to start" 1 sh -c "AGENT_SANDBOX_CONFIG='$work/config-conflict.toml' '$sandbox' -- true </dev/null"
# Case variants of the same host are the same conflict (DNS is case-insensitive).
sed 's/^deny = .*/deny = ["EXAMPLE.com"]/' "$work/config.toml" >"$work/config-conflict-case.toml"
expect "allow+deny conflict is caught case-insensitively" 1 sh -c "AGENT_SANDBOX_CONFIG='$work/config-conflict-case.toml' '$sandbox' -- true </dev/null"
# Host entries are validated before they reach the Squid ACL files.
sed 's/^allow = .*/allow = ["bad host"]/' "$work/config.toml" >"$work/config-badhost.toml"
expect "a host entry with whitespace refuses to start" 1 sh -c "AGENT_SANDBOX_CONFIG='$work/config-badhost.toml' '$sandbox' -- true </dev/null"
# A trailing dot names the same host but would match different Squid ACL layers; refuse it.
sed 's/^allow = .*/allow = ["example.com."]/' "$work/config.toml" >"$work/config-badhost-dot.toml"
expect "a host entry with a trailing dot refuses to start" 1 sh -c "AGENT_SANDBOX_CONFIG='$work/config-badhost-dot.toml' '$sandbox' -- true </dev/null"
# A private path may not overlap the private store that backs it.
sed 's|^private = .*|private = ["~/.cache/agent-sandbox"]|' "$work/config.toml" >"$work/config-private-overlap.toml"
expect "a private path overlapping the private store refuses to start" 1 sh -c "AGENT_SANDBOX_CONFIG='$work/config-private-overlap.toml' '$sandbox' -- true </dev/null"
# A per-agent read-only pin that does not exist yet inside the agent's read-write root.
python3 - "$work/config.toml" "$work/config-missing-pin.toml" "$work" <<'EOF'
import sys
src, dst, work = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(src).read()
old = f'read_only = ["{work}/agent-ro"]'
assert old in text, "agent read_only line not found in smoke config"
open(dst, "w").write(text.replace(old, f'read_only = ["{work}/agent-ro", "{work}/agent-rw/missing-pin"]'))
EOF
# Run as sh: the pin lives in [agent."sh"], and the launcher checks only the running
# agent's table (per-agent scoping) — with `-- true` the pin is invisible to the check.
expect "a missing per-agent pin inside the agent's read_write refuses to start" 1 sh -c "AGENT_SANDBOX_CONFIG='$work/config-missing-pin.toml' '$sandbox' -- sh -c true </dev/null"
# The proxy must refuse a squatted loopback port: Squid cannot bind it, and readiness is a
# full TLS handshake against the per-session CA, not a bare TCP connect.
expect "proxy refuses a squatted loopback port" 0 python3 - "$repo" "$work" <<'EOF'
import importlib.machinery, importlib.util, socket, sys
from pathlib import Path
repo, work = sys.argv[1], Path(sys.argv[2])
loader = importlib.machinery.SourceFileLoader("launcher", f"{repo}/bin/agent-sandbox")
spec = importlib.util.spec_from_loader("launcher", loader)
m = importlib.util.module_from_spec(spec)
loader.exec_module(m)
session = work / "squat-session"
(session / "pub").mkdir(parents=True)
squatter = socket.socket()
squatter.bind(("127.0.0.1", 0))
squatter.listen(1)
port = squatter.getsockname()[1]
try:
    m.start_proxy(session, ["example.com"], [443], [], legacy_tls=False, port=port)
    print("proxy started on a squatted port")
    sys.exit(1)
except SystemExit as e:
    if "squid failed to start" in str(e.code):
        sys.exit(0)
    print(f"unexpected exit: {e.code}")
    sys.exit(1)
finally:
    squatter.close()
EOF

backends=(bwrap)
command -v runsc >/dev/null && backends+=(gvisor)
for backend in "${backends[@]}"; do
	echo "--- $backend"
	expect "guard allows inside" 0 inside "$guard"
	expect "vibe guard allows inside (empty stdout)" 0 "$sandbox" --backend "$backend" -- sh -c 'test -z "$(sh -c "$1")"' _ "$vibe_guard"
	expect "project is writable" 0 inside "touch '$work/project/f'"
	expect "project read_only grant is readable and not writable" 0 inside "grep -qx shared-ok '$work/shared-ro/data.txt' && ! touch '$work/shared-ro/w'"
	expect "project pass_env grant passes through" 0 inside "[ \"\$SMOKE_PROJECT_VAR\" = granted-by-project ]"
	expect "per-agent pass_env passes through" 0 inside "[ \"\$SMOKE_AGENT_VAR\" = granted-by-agent ]"
	expect "per-agent read_write is writable" 0 inside "touch '$work/agent-rw/x'"
	expect "per-agent read_only is readable and not writable" 0 inside "grep -qx agent-ro-ok '$work/agent-ro/data.txt' && ! touch '$work/agent-ro/w'"
	expect "a command without an agent table gets no agent directories" 0 "$sandbox" --backend "$backend" -- bash -c "test ! -e '$work/agent-rw' && test ! -e '$work/agent-ro'" </dev/null
	expect "unlisted env var does not pass through" 0 inside "[ -z \"\$SMOKE_DENIED_VAR\" ]"
	expect "TCP forward reaches host port via sandbox loopback" 0 inside "python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\", 15432), 5); assert s.recv(32) == b\"PG-TCP-OK\\n\"'"
	expect "Unix socket forward reaches host socket via sandbox loopback" 0 inside "python3 -c 'import socket; s=socket.create_connection((\"127.0.0.1\", 15433), 5); assert s.recv(32) == b\"PG-UNIX-OK\\n\"'"
	expect "unforwarded host loopback port is still unreachable" 1 inside "python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", $blocked_host_port), 2)'"
	expect "PATH can't replace agent-sandbox's tools" 1 sh -c "PATH='$work/fakebin':\$PATH '$sandbox' --backend $backend -- true </dev/null; test -e '$work/fake-ran'"
	expect "the project's .git is read-only (config, hooks, commondir, rename)" 0 inside "! git config core.fsmonitor x && ! touch .git/hooks/pre-push && ! touch .git/commondir && ! mv .git .git-old"
	git config core.worktree "$work"
	expect "the project root ignores git config (core.worktree)" 1 sh -c "'$sandbox' --backend $backend -- touch '$work/escaped' </dev/null; test -e '$work/escaped'"
	git config --unset core.worktree
	expect "agent-sandbox's own files are read-only inside" 1 sh -c "'$work/project/tool/bin/agent-sandbox' --backend $backend -- touch '$work/project/tool/libexec/report.py' </dev/null"
	echo host >"$work/linked" && ln -f "$work/linked" "$work/project/linked"   # like a uv venv and uv's cache
	expect "writes to hard-linked project files don't reach the other links" 0 sh -c "'$sandbox' --backend $backend -- sh -c 'echo planted >>linked' </dev/null; ! grep -q planted '$work/linked'"
	# Regression: unshare_hardlinks() once copied to a predictable "<file>.agent-sandbox-copy"
	# name, so a symlink planted there by an earlier session made the copy overwrite its
	# target on the host. Copies now go to an unpredictable O_EXCL name renamed over the
	# original; a planted symlink must stay untouched.
	echo host2 >"$work/linked2" && ln -f "$work/linked2" "$work/project/linked2" \
		&& echo victim >"$work/victim" && ln -sf "$work/victim" "$work/project/linked2.agent-sandbox-copy"
	expect "a planted copy-symlink is not followed when unsharing hard links" 0 sh -c \
		"'$sandbox' --backend $backend -- true </dev/null; grep -qx victim '$work/victim' && test -L '$work/project/linked2.agent-sandbox-copy'"
	expect "private paths hide the host's directory" 1 inside "test -e ~/.cache/$marker/host"
	expect "private paths are writable" 0 inside "touch ~/.cache/$marker/in"
	expect "private paths don't write to the host's directory" 1 test -e "$HOME/.cache/$marker/in"
	expect "private paths persist across sessions" 0 inside "test -e ~/.cache/$marker/in"
	expect "/etc is read-only" 1 inside "touch /etc/agent-sandbox-test"
	expect "read-only pins nested under HOME are readable and not writable inside" 0 inside "grep -qx pin ~/.agent-sandbox-smoke-ro/data.txt && ! touch ~/.agent-sandbox-smoke-ro/w"
	expect "real home is not visible" 1 inside "test -e '$HOME/.bashrc' || test -e '$HOME/.ssh'"
	expect "host /tmp and /var/tmp are not visible" 1 inside "test -e /tmp/$marker.host || test -e /var/tmp/$marker.host"
	expect "private /tmp and /var/tmp are writable (1777)" 0 inside "touch /tmp/$marker.in /var/tmp/$marker.in && [ \$(stat -c %a /tmp) = 1777 ] && [ \$(stat -c %a /var/tmp) = 1777 ]"
	expect "sandbox temp files don't reach the host" 1 test -e "/tmp/$marker.in" -o -e "/var/tmp/$marker.in"
	expect "sandbox temp files don't reach the next session" 1 inside "test -e /tmp/$marker.in || test -e /var/tmp/$marker.in"
	expect "Windows drives are not mounted" 1 inside "test -e /mnt/c || test -n \"\${WSL_INTEROP:-}\" || test -e /run/WSL"
	expect "direct egress is impossible" 7 inside "curl -sS -m 5 --noproxy '*' https://1.1.1.1"
	expect "allowlisted host works via proxy" 0 inside "curl -fsS -m 15 -o /dev/null https://example.com"
	expect "other hosts are refused by proxy" 56 inside "curl -sS -m 15 -o /dev/null https://pypi.org"
	expect "deny list overrides an allow wildcard" 56 inside "curl -sS -m 15 -o /dev/null https://a.example.org"
	expect "plain HTTP is refused" 22 inside "curl -fsS -m 15 -o /dev/null http://example.com"
	expect "allowlisted name resolving to 127.0.0.1 is refused" 56 inside "curl -sS -m 15 -o /dev/null https://localtest.me"
	expect "no DNS resolution inside" 2 inside "getent hosts example.com"
	expect "nothing reaches the terminal before the agent's output" 0 sh -c "'$sandbox' --backend $backend -- python3 -c 'print(\"FIRST\")' 2>&1 </dev/null | head -1 | grep -qx FIRST"
	expect "exit report lists the blocked host" 0 sh -c "'$sandbox' --backend $backend -- curl -s -o /dev/null https://pypi.org 2>&1 </dev/null | grep -q 'blocked: pypi.org:443' && grep -q pypi.org \"\$(ls -t '$work'/state/agent-sandbox/reports/*.md | head -1)\""
	expect "exit report gives the deny-list reason" 0 sh -c "'$sandbox' --backend $backend -- curl -s -o /dev/null https://a.example.org 2>&1 </dev/null | grep -q 'on the deny list'"
	expect "proxy relay errors stay off the agent's terminal" 1 sh -c "'$sandbox' --backend $backend -- python3 .probe.py tunnel_abort 2>&1 </dev/null | grep -E 'socat|as-relay|Traceback'"
	for probe in userns io_uring ptrace vsock x32 unix pidfd_getfd socket64 socketpair_inet personality; do
		expect "seccomp: $probe denied" 0 inside "python3 .probe.py $probe"
	done
	expect "pre-seccomp bridges are not hijackable via /proc/pid/mem" 0 inside "python3 .probe.py bridge_mem"
	expect "seccomp: threads still work" 0 inside "python3 .probe.py threads"
	expect "seccomp: socketpair still works" 0 inside "python3 .probe.py socketpair"
	expect "seccomp: TIOCSTI denied (on a real tty)" 0 script -qec "$sandbox --backend $backend -- python3 .probe.py tiocsti" /dev/null
	# watchdog: proxy death mid-session kills the agent (fail-closed), exit 137 = 128+SIGKILL.
	# Race guard: the agent writes a marker in the project dir (visible on both sides of the
	# bind mount) only once it actually executes — strictly after start_proxy's TLS readiness
	# probe finished and the watchdog loop began. Killing squid before that makes start_proxy
	# itself die (exit 1) instead of the watchdog reacting.
	rm -f "$work/project/agent-started"
	"$sandbox" --backend "$backend" -- sh -c "touch '$work/project/agent-started'; sleep 30" </dev/null >"$work/wd.out" 2>&1 &
	wd_pid=$!
	sq_pid=""
	for _ in $(seq 1 300); do
		sq_pid=$(pgrep -P "$wd_pid" -x squid | head -1)
		[ -n "$sq_pid" ] && [ -f "$work/project/agent-started" ] && break
		sleep 0.1
	done
	[ -n "$sq_pid" ] && kill "$sq_pid"
	wait "$wd_pid"; wd_code=$?
	if [ "$wd_code" = 137 ] && grep -q 'proxy died mid-session' "$work/wd.out"; then
		echo "ok   watchdog kills the agent when the proxy dies"
	else
		echo "FAIL watchdog (exit $wd_code, squid '$sq_pid', marker $([ -f "$work/project/agent-started" ] && echo yes || echo no))"; sed 's/^/     /' "$work/wd.out" | head -8; failures=$((failures+1))
	fi
	if [ "$backend" = bwrap ]; then
		expect "Landlock blocks writes the mounts allow" 1 inside "touch /run/landlock-test"
	fi
	# An empty allowlist starts no proxy at all: nothing could pass it, so Squid and the
	# in-sandbox relay are skipped and the report says so.
	sed 's/^allow = .*/allow = []/' "$work/config.toml" >"$work/config-nohost.toml"
	expect "an empty allowlist starts no proxy and says so" 0 sh -c \
		"AGENT_SANDBOX_CONFIG='$work/config-nohost.toml' '$sandbox' --backend $backend -- true </dev/null 2>&1 | grep -q 'no network (empty allowlist)'"
	if [ "$backend" = gvisor ]; then
		sed '1a gvisor_platform = "bogus"' "$work/config.toml" >"$work/config-badplatform.toml"
		expect "an unknown gvisor_platform refuses to start" 1 sh -c \
			"AGENT_SANDBOX_CONFIG='$work/config-badplatform.toml' '$sandbox' --backend gvisor -- true </dev/null"
	fi
done

echo
[ "$failures" = 0 ] && echo "all checks passed" || echo "$failures check(s) failed"
exit "$failures"
