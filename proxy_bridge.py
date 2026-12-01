#!/usr/bin/env python3
"""
Lightweight local HTTP CONNECT -> authenticated SOCKS5 bridge.

Chromium (including Playwright's Chromium) does not support SOCKS5 username/password
authentication natively. This module runs an ephemeral loopback HTTP proxy on
127.0.0.1:<free_port> and forwards both HTTPS (CONNECT) and plain HTTP requests
through an upstream authenticated SOCKS5 proxy via PySocks.
"""
from __future__ import annotations

import select
import socket
import threading
from urllib.parse import urlsplit


def _recv_until(sock: socket.socket, marker: bytes, max_bytes: int = 65536) -> bytes:
    buf = bytearray()
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("HTTP proxy header too large")
    return bytes(buf)


def _relay_bidirectional(a: socket.socket, b: socket.socket, idle_timeout: float = 120.0) -> None:
    sockets = [a, b]
    while True:
        try:
            readable, _, exceptional = select.select(sockets, [], sockets, idle_timeout)
        except OSError:
            return
        if exceptional or not readable:
            return
        for src in readable:
            dst = b if src is a else a
            try:
                data = src.recv(65536)
            except OSError:
                return
            if not data:
                return
            try:
                dst.sendall(data)
            except OSError:
                return


class LocalSocks5HttpBridge:
    """Loopback HTTP proxy forwarding to an upstream SOCKS5 proxy (with optional auth)."""

    def __init__(
        self,
        upstream_host: str,
        upstream_port: int,
        username: str | None = None,
        password: str | None = None,
        rdns: bool = True,
        connect_timeout: float = 25.0,
    ) -> None:
        try:
            import socks  # noqa: F401
        except ImportError as e:
            raise RuntimeError(
                "Authenticated SOCKS5 proxies require PySocks: pip install PySocks"
            ) from e

        self.upstream_host = upstream_host
        self.upstream_port = int(upstream_port)
        self.username = username
        self.password = password
        self.rdns = rdns
        self.connect_timeout = connect_timeout

        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self.local_port: int = 0

    @property
    def local_url(self) -> str:
        return f"http://127.0.0.1:{self.local_port}"

    def start(self) -> str:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(64)
        srv.settimeout(0.5)
        self.local_port = srv.getsockname()[1]
        self._server_sock = srv
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name=f"socks5-bridge-{self.local_port}",
            daemon=True,
        )
        self._accept_thread.start()
        return self.local_url

    def close(self) -> None:
        self._stop_event.set()
        srv = self._server_sock
        self._server_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)

    def __enter__(self) -> LocalSocks5HttpBridge:
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _open_upstream(self, dest_host: str, dest_port: int) -> socket.socket:
        import socks

        upstream = socks.socksocket()
        upstream.set_proxy(
            proxy_type=socks.SOCKS5,
            addr=self.upstream_host,
            port=self.upstream_port,
            rdns=self.rdns,
            username=self.username,
            password=self.password,
        )
        upstream.settimeout(self.connect_timeout)
        upstream.connect((dest_host, dest_port))
        upstream.settimeout(None)
        return upstream

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            srv = self._server_sock
            if srv is None:
                return
            try:
                client_sock, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(
                target=self._handle_client,
                args=(client_sock,),
                daemon=True,
            ).start()

    def _handle_client(self, client_sock: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client_sock.settimeout(15.0)
            raw = _recv_until(client_sock, b"\r\n\r\n")
            if not raw or b"\r\n\r\n" not in raw:
                return
            header_bytes, remainder = raw.split(b"\r\n\r\n", 1)
            lines = header_bytes.decode("latin-1").split("\r\n")
            if not lines:
                return
            parts = lines[0].split(" ", 2)
            if len(parts) < 3:
                return
            method, target, version = parts

            if method.upper() == "CONNECT":
                if target.startswith("["):
                    host_part, _, port_part = target[1:].partition("]:")
                    dest_host = host_part
                    dest_port = int(port_part or "443")
                elif ":" in target:
                    dest_host, port_str = target.rsplit(":", 1)
                    dest_port = int(port_str)
                else:
                    dest_host, dest_port = target, 443

                try:
                    upstream = self._open_upstream(dest_host, dest_port)
                except Exception:
                    client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    return

                client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if remainder:
                    upstream.sendall(remainder)
                client_sock.settimeout(None)
                _relay_bidirectional(client_sock, upstream)
            else:
                # Plain HTTP proxy request
                parsed = urlsplit(target)
                if not parsed.hostname:
                    client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    return
                dest_host = parsed.hostname
                dest_port = parsed.port or 80
                rel_path = parsed.path or "/"
                if parsed.query:
                    rel_path = f"{rel_path}?{parsed.query}"

                out_headers = [f"{method} {rel_path} {version}"]
                has_host = False
                for hline in lines[1:]:
                    lower = hline.lower()
                    if lower.startswith("proxy-connection:") or lower.startswith("proxy-authorization:"):
                        continue
                    if lower.startswith("connection:"):
                        continue
                    if lower.startswith("host:"):
                        has_host = True
                    out_headers.append(hline)
                if not has_host:
                    host_hdr = dest_host if dest_port == 80 else f"{dest_host}:{dest_port}"
                    out_headers.append(f"Host: {host_hdr}")
                out_headers.append("Connection: close")
                req_blob = ("\r\n".join(out_headers) + "\r\n\r\n").encode("latin-1") + remainder

                try:
                    upstream = self._open_upstream(dest_host, dest_port)
                except Exception:
                    client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    return

                upstream.sendall(req_blob)
                client_sock.settimeout(None)
                _relay_bidirectional(client_sock, upstream)
        except Exception:
            pass
        finally:
            for s in (upstream, client_sock):
                if s is not None:
                    try:
                        s.close()
                    except OSError:
                        pass
