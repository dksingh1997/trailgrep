"""Container health check: GET /healthz on the address the server listens on.

Exits 0 when the server answers 200, 1 otherwise. Standard library only, so the image
needs no curl. The address comes from TRAILGREP_LISTEN (default 127.0.0.1:8280); a wildcard
bind address is replaced by the loopback address.

The API and the two node roles have separate TLS settings. A complete certificate
and key pair selects HTTPS for the corresponding service. It does not verify the certificate: the check talks to its own container over
the loopback address, and the certificate names the public host, not 127.0.0.1.
"""

import os
import ssl
import sys
import urllib.request
from typing import Any, Callable, Dict, Optional

DEFAULT_LISTEN = "127.0.0.1:8280"
WILDCARDS = ("", "0.0.0.0", "::", "[::]", "*")


def tls_on(environ: Dict[str, str], role: str = "planner") -> bool:
    """Only credentials for the probed listener determine the scheme."""
    if role not in ("planner", "reader", "writer"):
        raise ValueError("health role must be planner, reader or writer")
    pair = (("TRAILGREP_TLS_CERT", "TRAILGREP_TLS_KEY") if role == "planner"
            else ("TRAILGREP_CLUSTER_TLS_CERT", "TRAILGREP_CLUSTER_TLS_KEY"))
    return all((environ.get(name) or "").strip() for name in pair)


def health_url(listen: Optional[str], tls: bool = False) -> str:
    """Turn a `host:port` listen address into the URL of the liveness endpoint."""
    listen = (listen or DEFAULT_LISTEN).strip()
    host, _, port = listen.rpartition(":")
    if not port.isdigit():
        raise ValueError("TRAILGREP_LISTEN must look like host:port, got %r" % (listen,))
    if host in WILDCARDS:
        host = "127.0.0.1"
    elif ":" in host and not host.startswith("["):
        host = "[%s]" % host
    return "%s://%s:%s/healthz" % ("https" if tls else "http", host, port)


def loopback_context() -> ssl.SSLContext:
    """A TLS client context for the check's own server: encrypted, not verified."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def check(url: str, opener: Optional[Callable[..., Any]] = None, timeout: float = 3.0) -> bool:
    """True when `url` answers with HTTP 200. `opener` is injectable for tests."""
    opener = opener or urllib.request.urlopen
    try:
        if url.startswith("https://"):
            response = opener(url, timeout=timeout, context=loopback_context())
        else:
            response = opener(url, timeout=timeout)
        try:
            return int(getattr(response, "status", 0)) == 200
        finally:
            close = getattr(response, "close", None)
            if close is not None:
                close()
    except Exception:
        return False


def main(environ: Optional[Dict[str, str]] = None,
         opener: Optional[Callable[..., Any]] = None, role: Optional[str] = None) -> int:
    environ = os.environ if environ is None else environ
    try:
        metrics = environ.get("TRAILGREP_NODE_METRICS_LISTEN")
        listener = role or ("writer" if metrics else "planner")
        listen = metrics if listener == "writer" else environ.get("TRAILGREP_LISTEN")
        if listener == "writer" and not listen:
            return 1
        url = health_url(listen, tls_on(environ, listener))
    except ValueError as error:
        sys.stderr.write("%s\n" % error)
        return 1
    return 0 if check(url, opener) else 1


if __name__ == "__main__":
    sys.exit(main(role=sys.argv[1] if len(sys.argv) > 1 else None))
