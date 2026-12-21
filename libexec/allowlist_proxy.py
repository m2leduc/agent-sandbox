"""CONNECT-only allowlist proxy for the Windows launcher (Linux uses Squid instead).

Applies the rules of the Linux Squid config, in the same order:
  1. refuse anything that isn't CONNECT, and any port not listed;
  2. refuse names on the explicit deny list (deny wins over the allowlist);
  3. refuse names not on the allowlist, before any DNS lookup (no DNS exfiltration through
     the proxy);
  4. refuse names that resolve to loopback, private, link-local or metadata addresses, and
     connect to the address that was checked (no DNS rebinding between check and connect).

Each attempt is logged in the launcher's Squid logformat
(`epoch duration_ms status method url bytes_up bytes_down`) so report.py parses both.
"""

import asyncio
import ipaddress
import socket
import threading
import time
from pathlib import Path

from report import host_allowed

# Refused destination networks. The IPv6 transition prefixes (::/96 IPv4-compatible, NAT64
# 64:ff9b::/96 and 64:ff9b:1::/48, Teredo 2001::/32, 6to4 2002::/16) can embed loopback or
# private IPv4 addresses; ipaddress.is_global considers some of them global, so the explicit
# list is the enforcement. Used by the proxy and by the Windows launcher's pinned mode.
# Kept identical to the launcher's PRIVATE_RANGES: no entry may be a subnet of another
# (Squid's dst ACL silently ignores the supernet then), so ::/128 and ::1 are omitted —
# ::/96 covers them.
PRIVATE_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 "
    "192.168.0.0/16 198.18.0.0/15 224.0.0.0/3 ::/96 ::ffff:0:0/96 64:ff9b::/96 "
    "64:ff9b:1::/48 2001::/32 2002::/16 fc00::/7 fe80::/10 ff00::/8").split()]
HEAD_LIMIT = 16384  # enforced via start_server(limit=...); readuntil then raises LimitOverrunError
TIMEOUT = 15


def is_private(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    return any(ip in net for net in PRIVATE_NETS if net.version == ip.version)


class AllowlistProxy:
    def __init__(self, hosts: list[str], ports: list[int], log_path: Path, deny: list[str] = ()):
        self.hosts, self.ports, self.deny = hosts, set(ports), deny
        self.log = open(log_path, "a", buffering=1, encoding="utf-8")
        self.port = 0
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> int:
        self._thread.start()
        self._ready.wait(10)
        if not self.port:
            raise OSError("allowlist proxy did not start")
        return self.port

    def stop(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(5)
        self.log.close()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        # Connections reset mid-tunnel are routine; asyncio would print them on the agent's
        # terminal. The access log records every connection.
        self._loop.set_exception_handler(lambda loop, context: None)
        server = self._loop.run_until_complete(
            asyncio.start_server(self._client, "127.0.0.1", 0, limit=HEAD_LIMIT))
        self.port = server.sockets[0].getsockname()[1]
        self._ready.set()
        self._loop.run_forever()
        server.close()
        tasks = asyncio.all_tasks(self._loop)
        for task in tasks:
            task.cancel()
        self._loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
        self._loop.close()

    def _write(self, started: float, status: str, method: str, url: str, up: int = 0, down: int = 0) -> None:
        duration = round((time.time() - started) * 1000)
        self.log.write(f"{started:.3f} {duration} {status} {method} {url} {up} {down}\n")

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        started = time.time()
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), TIMEOUT)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, OSError):
            writer.close()
            return
        parts = head.split(b"\r\n", 1)[0].decode("latin-1").split()
        method, url = (parts + ["-", "-"])[:2]
        reason = self._refusal(method, url)
        if reason:
            await self._deny(writer, started, method, url, reason)
            return
        host, _, port = url.rpartition(":")
        host = host.strip("[]")
        try:
            infos = await asyncio.wait_for(self._loop.getaddrinfo(host, int(port), type=socket.SOCK_STREAM), TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            await self._deny(writer, started, method, url, "name does not resolve", status="TCP_TUNNEL/503", code=503)
            return
        addresses = [info[4][0] for info in infos]
        if not addresses or any(is_private(a) for a in addresses):
            await self._deny(writer, started, method, url, "resolves to a private address")
            return
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(addresses[0], int(port)), TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            await self._deny(writer, started, method, url, "upstream connect failed", status="TCP_TUNNEL/503", code=503)
            return
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        counts = [0, 0]
        try:
            await asyncio.gather(self._pipe(reader, up_writer, counts, 0), self._pipe(up_reader, writer, counts, 1))
        finally:  # also when the session ends with the tunnel still open
            self._write(started, "TCP_TUNNEL/200", method, url, counts[0], counts[1])

    def _refusal(self, method: str, url: str) -> str | None:
        if method != "CONNECT":
            return "not CONNECT"
        host, _, port = url.rpartition(":")
        if not port.isdigit() or int(port) not in self.ports:
            return "port"
        host = host.strip("[]")
        if host_allowed(host, self.deny):
            return "on the deny list"
        if not host_allowed(host, self.hosts):
            return "not allowlisted"
        return None

    async def _deny(self, writer, started, method, url, reason, status="TCP_DENIED/403", code=403) -> None:
        self._write(started, status, method, url)
        body = f"agent-sandbox: blocked ({reason})\n".encode()
        try:
            writer.write(f"HTTP/1.1 {code} {'Forbidden' if code == 403 else 'Service Unavailable'}\r\n"
                         f"Content-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
            await writer.drain()
        except OSError:
            pass
        writer.close()

    @staticmethod
    async def _pipe(reader, writer, counts, index) -> None:
        try:
            while data := await reader.read(65536):
                counts[index] += len(data)
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass
