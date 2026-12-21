"""Unit tests for the refused-destination network lists:

  python3 tests/network-checks.py

The launcher's PRIVATE_RANGES (Squid dst ACL) and allowlist_proxy's PRIVATE_NETS (Windows
proxy and pinned mode) must agree, contain no entry that is a subnet of another (Squid's
dst ACL silently ignores the supernet then — verified against squid 6.14), and cover the
IPv6 transition prefixes that can embed loopback/private IPv4 addresses.
"""

import importlib.machinery
import importlib.util
import ipaddress
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


sys.path.insert(0, str(REPO / "libexec"))
proxy = load("allowlist_proxy", REPO / "libexec" / "allowlist_proxy.py")
linux = load("launcher", REPO / "bin" / "agent-sandbox")

failures = 0


def check(name, ok):
    global failures
    print(("ok   " if ok else "FAIL ") + name)
    failures += 0 if ok else 1


squid_nets = [ipaddress.ip_network(n) for n in linux.PRIVATE_RANGES.split()]
proxy_nets = list(proxy.PRIVATE_NETS)

check("both lists agree", {str(n) for n in squid_nets} == {str(n) for n in proxy_nets})

for version in (4, 6):
    nets = [n for n in squid_nets if n.version == version]
    pairs = [(str(a), str(b)) for a in nets for b in nets if a != b and a.subnet_of(b)]
    check(f"IPv{version}: no entry is a subnet of another (Squid would ignore the supernet)", not pairs)

# Addresses that must be refused: loopback/private IPv4, and IPv6 transition addresses
# embedding them (::/96 IPv4-compatible, NAT64, Teredo, 6to4, IPv4-mapped).
must_be_private = [
    "127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1",
    "::1", "::", "::7f00:1", "::127.0.0.1", "::ffff:127.0.0.1",
    "64:ff9b::7f00:1", "64:ff9b:1::7f00:1", "2001::7f00:1", "2002:7f00:1::",
    "fc00::1", "fe80::1", "ff02::1",
]
for addr in must_be_private:
    ip = ipaddress.ip_address(addr)
    check(f"Squid list refuses {addr}", any(ip in n for n in squid_nets if n.version == ip.version))
    check(f"proxy is_private({addr})", proxy.is_private(addr))

# A public address must stay reachable.
check("proxy is_private(1.1.1.1) is False", not proxy.is_private("1.1.1.1"))
check("proxy is_private(2606:4700:4700::1111) is False", not proxy.is_private("2606:4700:4700::1111"))

print("FAIL" if failures else "all ok", f"({failures} failures)" if failures else "")
sys.exit(1 if failures else 0)
