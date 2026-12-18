# SPDX-License-Identifier: GPL-2.0-or-later
"""DNS and HTTP for the isolated link.

* DNS  udp/53: every A query is answered with this PC's address. Nothing is
  forwarded, so no name ever resolves to the internet.
* HTTP tcp/80: Nintendo's connection-test hosts get the reply the console
  expects (200 + "X-Organization: Nintendo"); every other host gets 404.

The connection-test hosts and responses are adapted from 90DNS by Ave,
https://gitlab.com/a/90dns (revision 4d477d71). Standard library only.
"""
from __future__ import annotations

import datetime as dt
import errno
import http.server
import socket
import struct
import threading
from pathlib import Path
from typing import Callable

from . import DEFAULT_CONSOLE_IP, DEFAULT_IP, DEFAULT_PREFIX, validate_addresses

LEGACY_CHECK_HOST = "conntest.nintendowifi.net"
LEGACY_CHECK_BODY = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
    '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">'
    '<html><head><title>HTML Page</title></head><body bgcolor="#FFFFFF">'
    "This is test.html page</body></html>"
).encode()
CHECK_HOSTS = frozenset({
    "ctest.cdn.nintendo.net",
    "ctest.p01.ctest.srv.nintendo.net",  # used by the Switch 2 connection test
    "ctest-dl-lp1.cdn.nintendo.net",
    "ctest-ul-lp1.cdn.nintendo.net",
    "api.p01.lp1.ctest.srv.nintendo.net",
    "api-ipv6.p01.lp1.ctest.srv.nintendo.net",
})
QTYPE_NAMES = {1: "A", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


# ---------------------------------------------------------------------- DNS
def build_dns_reply(query: bytes, answer_ip: str, ttl: int = 30):
    """Answer one DNS query. Returns (reply, name, qtype), or None to ignore it.

    A/ANY get `answer_ip`; every other type gets an empty NOERROR answer."""
    if len(query) < 12:
        return None
    tid, flags, qdcount = struct.unpack("!HHH", query[:6])
    if flags & 0x8000 or qdcount != 1:          # a response, or not one question
        return None
    pos, labels = 12, []
    while True:                                 # read the question name
        if pos >= len(query):
            return None
        length = query[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 or pos + 1 + length > len(query):
            return None
        labels.append(query[pos + 1:pos + 1 + length])
        pos += 1 + length
    if pos + 4 > len(query):
        return None
    qtype, qclass = struct.unpack("!HH", query[pos:pos + 4])
    name = b".".join(labels).decode("ascii", "replace").lower()
    opcode = (flags >> 11) & 0xF
    # Response + authoritative + recursion available; echo RD; NOTIMP for odd opcodes.
    rflags = 0x8000 | 0x0400 | 0x0080 | (flags & 0x0100) | (4 if opcode else 0)
    answer = b""
    if not opcode and qtype in (1, 255) and qclass in (1, 255):
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(answer_ip)
    header = struct.pack("!HHHHHH", tid, rflags, 1, 1 if answer else 0, 0, 0)
    return header + query[12:pos + 4] + answer, name, qtype


# --------------------------------------------------------------------- HTTP
class CheckHandler(http.server.BaseHTTPRequestHandler):
    """Answers the connection test; 404 for anything else."""
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "nginx", ""

    def _reply(self, send_body: bool) -> None:
        host = (self.headers.get("Host") or "").strip().lower().split(":")[0].rstrip(".")
        if host == LEGACY_CHECK_HOST:
            status, ctype, body = 200, "text/html", LEGACY_CHECK_BODY
        elif host in CHECK_HOSTS:
            status, ctype, body = 200, "text/plain", b"ok"
        else:
            status, ctype, body = 404, "text/plain", b"Offline link: no internet.\n"
        net: OfflineNet = self.server.owner
        net.count("checks" if status == 200 else "rejected")
        net.log("HTTP", f"{self.client_address[0]} {self.command} {host[:100]} {self.path[:100]} "
                        f"-> {'connection check 200' if status == 200 else '404'}")
        self.send_response(status)
        if status == 200:
            self.send_header("X-Organization", "Nintendo")
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if send_body:
            self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        self._reply(True)

    do_POST = do_GET

    def do_HEAD(self):
        self._reply(False)

    def log_message(self, fmt, *args):  # OfflineNet.log replaces this
        pass


class _HTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, sock: socket.socket, owner: "OfflineNet"):
        super().__init__(sock.getsockname(), CheckHandler, bind_and_activate=False)
        self.socket.close()
        self.socket, self.owner = sock, owner  # use our already-bound socket
        self.server_activate()


# ------------------------------------------------------------------ service
class OfflineNet:
    """Runs DNS and HTTP on `ip` in background threads. start()/stop() can repeat."""

    def __init__(self, ip: str = DEFAULT_IP, prefix: int = DEFAULT_PREFIX,
                 console_ip: str = DEFAULT_CONSOLE_IP,
                 log_dir: str | Path | None = None,
                 on_log: Callable[[str], None] | None = None, ports: dict | None = None):
        self.network = validate_addresses(ip, prefix, console_ip)
        self.ip, self.console_ip = ip, console_ip
        self.ports = {"dns": 53, "http": 80, **(ports or {})}
        self.log_dir = Path(log_dir) if log_dir else None
        self.on_log = on_log or (lambda line: print(line, flush=True))
        self.stats = dict.fromkeys(("dns", "checks", "rejected"), 0)
        self.state = {"dns": "stopped", "http": "stopped"}
        self.log_path: Path | None = None
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._http: _HTTPServer | None = None
        self._file = None

    # -- helpers
    def log(self, tag: str, message: str) -> None:
        line = f"{dt.datetime.now():%H:%M:%S} {tag:<5} {message}"
        with self._lock:
            if self._file:
                self._file.write(line + "\n")
                self._file.flush()
        self.on_log(line)

    def count(self, key: str) -> None:
        with self._lock:
            self.stats[key] += 1

    def stats_line(self) -> str:
        return " ".join(f"{k}={v}" for k, v in self.stats.items())

    @property
    def running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    def _bind(self, name: str, kind: int, port: int):
        """Bind to (ip, port). While the address is missing (cable unplugged),
        wait and retry. Returns None if stopped or the port is unavailable."""
        key, waiting = name.lower(), False
        while not self._stop.is_set():
            sock = socket.socket(socket.AF_INET, kind)
            try:
                sock.bind((self.ip, port))
            except OSError as exc:
                sock.close()
                if exc.errno == errno.EADDRNOTAVAIL or getattr(exc, "winerror", None) == 10049:
                    if not waiting:
                        self.state[key], waiting = "waiting for link", True
                        self.log(name, f"{self.ip} is not up yet (cable unplugged or console off?); waiting")
                    self._stop.wait(2)
                    continue
                self.state[key] = "error"
                self.log(name, f"cannot use {self.ip}:{port} ({exc}); is another copy running?")
                return None
            with self._lock:
                self._sockets.append(sock)
            self.state[key] = "running"
            return sock
        return None

    # -- services
    def _serve_udp(self, name: str, port: int, answer, description: str) -> None:
        sock = self._bind(name, socket.SOCK_DGRAM, port)
        if not sock:
            return
        self.log(name, f"listening on {self.ip}:{port} ({description})")
        while not self._stop.is_set():
            try:
                data, peer = sock.recvfrom(1500)
            except ConnectionResetError:  # Windows reports ICMP port-unreachable here
                continue
            except OSError:               # socket closed by stop()
                break
            for reply, addr in answer(data, peer):
                try:
                    sock.sendto(reply, addr)
                except OSError as exc:
                    self.log(name, f"send to {addr[0]} failed: {exc}")
        self.state[name.lower()] = "stopped"

    def _answer_dns(self, data: bytes, peer):
        result = build_dns_reply(data, self.ip)
        if not result:
            return []
        reply, qname, qtype = result
        self.count("dns")
        self.log("DNS", f"{peer[0]} {QTYPE_NAMES.get(qtype, qtype)} {qname[:120]} -> "
                        f"{self.ip if qtype in (1, 255) else 'no records'}")
        return [(reply, peer)]

    def _serve_http(self) -> None:
        sock = self._bind("HTTP", socket.SOCK_STREAM, self.ports["http"])
        if not sock:
            return
        self._http = server = _HTTPServer(sock, self)
        if not self._stop.is_set():
            self.log("HTTP", f"listening on {self.ip}:{self.ports['http']} (connection test only)")
            server.serve_forever(poll_interval=0.3)
        server.server_close()
        self.state["http"] = "stopped"

    # -- control
    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        if self.log_dir:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            self.log_path = self.log_dir / f"offline-net-{stamp}.log"
            self._file = open(self.log_path, "a", encoding="utf-8")
        self.log("INFO", f"isolated link {self.network}, this PC {self.ip}, console {self.console_ip}; "
                         "no forwarding, no upstream DNS")
        if self.log_path:
            self.log("INFO", f"log file: {self.log_path}")
        self._threads = [
            threading.Thread(target=lambda: self._serve_udp("DNS", self.ports["dns"], self._answer_dns,
                                                            f"every name -> {self.ip}"), daemon=True),
            threading.Thread(target=self._serve_http, daemon=True),
        ]
        for t in self._threads:
            t.start()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        if self._http:  # shutdown() waits for serve_forever, so bound the wait
            closer = threading.Thread(target=self._http.shutdown, daemon=True)
            closer.start()
            closer.join(timeout)
            self._http = None
        with self._lock:
            for sock in self._sockets:
                sock.close()
            self._sockets.clear()
        for t in self._threads:
            t.join(timeout)
        self.log("INFO", f"stopped ({self.stats_line()})")
        with self._lock:
            if self._file:
                self._file.close()
                self._file = None
