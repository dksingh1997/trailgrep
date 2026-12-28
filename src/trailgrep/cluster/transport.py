"""Optional HTTPS on node ports, with a single no-downgrade switch for planners."""

from __future__ import annotations

import os
from http.server import ThreadingHTTPServer
from typing import Any

CERT = "TRAILGREP_CLUSTER_TLS_CERT"
KEY = "TRAILGREP_CLUSTER_TLS_KEY"
REQUIRE = "TRAILGREP_CLUSTER_REQUIRE_TLS"


def required() -> bool:
    flag = os.environ.get(REQUIRE, "0").strip().lower()
    if flag not in ("0", "1", "false", "true"):
        raise ValueError(REQUIRE + " must be 0 or 1")
    return flag in ("1", "true")


class NodeServer(ThreadingHTTPServer):
    """Load the chain before binding. The bounded handler performs the handshake."""

    def __init__(self, address: tuple, handler: type):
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
