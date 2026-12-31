"""Optional HTTPS on node ports, with a single no-downgrade switch for planners."""

from __future__ import annotations

import os
import threading
from http.server import ThreadingHTTPServer
from typing import Any

from .. import measurements

REUSE = "X-Trailgrep-Reuse"
CERT = "TRAILGREP_CLUSTER_TLS_CERT"
KEY = "TRAILGREP_CLUSTER_TLS_KEY"
REQUIRE = "TRAILGREP_CLUSTER_REQUIRE_TLS"


def required() -> bool:
    flag = os.environ.get(REQUIRE, "0").strip().lower()
    if flag not in ("", "0", "1", "false", "true", "yes", "no", "off", "on"):
        raise ValueError(REQUIRE + " must be 0 or 1")
    return flag in ("1", "true", "on", "yes")


class NodeServer(ThreadingHTTPServer):
    """Load the chain before binding. The bounded handler performs the handshake."""

    connection_timeout = 3

    def __init__(self, address: tuple, handler: type, max_connections: int = 8):
        self._max_connections = max_connections
        self._slot_lock = threading.Lock()
        self._tls_refusals = threading.BoundedSemaphore(2)
        self._claimed: dict[int, bool] = {}
        strict = required()
        cert, key = (os.environ.get(name, "").strip() for name in (CERT, KEY))
        self._tls = None
        if strict or cert or key:
            if not cert or not key:
                raise ValueError("Set both " + CERT + " and " + KEY + " for node TLS")
            from ..server.tls import make_context

            self._tls = make_context(cert, key)
        self.scheme = "https" if self._tls is not None else "http"
        super().__init__(address, handler)

    def get_request(self) -> Any:
        connection, address = self.socket.accept()
        if self._tls is not None:
            try:
                connection = self._tls.wrap_socket(
                    connection, server_side=True, do_handshake_on_connect=False)
            except BaseException:
                connection.close()
                raise
        return connection, address

    def refuse(self, request: Any) -> None:
        # Plain refusals fit in a single nonblocking send. A TLS refusal needs
        # a handshake, so it has its own small bound and never blocks accept().
        def reply() -> None:
            try:
                request.settimeout(0.25 if self._tls else 0.0)
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n"
                                b"Retry-After: 1\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
                if self._tls:
                    self._tls_refusals.release()

        if not self._tls:
            reply()
        elif self._tls_refusals.acquire(False):
            try:
                threading.Thread(target=reply, daemon=True).start()
            except RuntimeError:
                self._tls_refusals.release()
                self.shutdown_request(request)
        else:
            self.shutdown_request(request)

    def process_request(self, request: Any, client_address: Any) -> None:
        request.settimeout(self.connection_timeout)
        key = id(request)
        with self._slot_lock:
            full = len(self._claimed) >= self._max_connections
            if not full:
                self._claimed[key] = False
        if full:
            self.refuse(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # SIGTERM can interrupt Thread.start() *after* the handler began.
            # Only roll back a reservation the handler has not taken over.
            with self._slot_lock:
                if self._claimed.get(key) is False:
                    del self._claimed[key]
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        key = id(request)
        with self._slot_lock:
            if key not in self._claimed:
                # The interrupted accept loop has already withdrawn the slot
                # and socketserver closes the request on that path.
                return
            self._claimed[key] = True
        try:
            # Do this in the bounded handler, never in the accept loop. Only
            # failures of this handshake count here, not application faults.
            if self._tls is not None:
                try:
                    request.do_handshake()
                except OSError:
                    measurements.inc("node_tls_handshake_failures_total")
                    self.shutdown_request(request)
                    return
            super().process_request_thread(request, client_address)
        finally:
            with self._slot_lock:
                del self._claimed[key]
