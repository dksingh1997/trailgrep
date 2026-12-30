"""Container health check: GET /healthz on the address the server listens on.

Exits 0 when the server answers 200, 1 otherwise. Standard library only, so the image
needs no curl. The address comes from TRAILGREP_LISTEN (default 127.0.0.1:8280); a wildcard
bind address is replaced by the loopback address.

The API and the two node roles have separate TLS settings. A complete certificate
and key pair selects HTTPS for the corresponding service. It does not verify the certificate: the check talks to its own container over
the loopback address, and the certificate names the public host, not 127.0.0.1.

Which listener is probed depends on what the container runs:

    python healthcheck.py            the role of the container's own command
    python healthcheck.py reader     a search node (`trailgrep node search`)
    python healthcheck.py writer     an ingest node (`trailgrep node ingest`)
    python healthcheck.py planner    the API server (`trailgrep serve`)

Without an argument the role is read from the command line of the container's first
process (`/proc/1/cmdline`): `node search` is a reader and `node ingest` a writer. Any
other command, and one that cannot be read, is the API server, or a writer when
TRAILGREP_NODE_METRICS_LISTEN is set. The image's own HEALTHCHECK passes no argument,
so a search node started from the image with the node certificate pair is probed over
HTTPS, as it listens. A writer has no listener of its own: it is probed on
TRAILGREP_NODE_METRICS_LISTEN and is unhealthy without one.
"""

import os
import ssl
import sys
import urllib.request
from typing import Any, Callable, Dict, Optional

DEFAULT_LISTEN = "127.0.0.1:8280"
WILDCARDS = ("", "0.0.0.0", "::", "[::]", "*")
ROLES = ("planner", "reader", "writer")
#: The command line of the process the container was started for.
COMMAND = "/proc/1/cmdline"
_NODE_ROLES = {"search": "reader", "ingest": "writer"}


def tls_on(environ: Dict[str, str], role: str = "planner") -> bool:
    """Only credentials for the probed listener determine the scheme."""
    if role not in ROLES:
        raise ValueError("health role must be planner, reader or writer")
    pair = (("TRAILGREP_TLS_CERT", "TRAILGREP_TLS_KEY") if role == "planner"
            else ("TRAILGREP_CLUSTER_TLS_CERT", "TRAILGREP_CLUSTER_TLS_KEY"))
    return all((environ.get(name) or "").strip() for name in pair)


def command_line(path: Optional[str] = None) -> Optional[bytes]:
    """The words the container's first process was started with, as the kernel keeps
    them (separated by NUL); None where that cannot be read."""
    try:
        with open(path or COMMAND, "rb") as handle:
            return handle.read(65536)
    except OSError:
        return None


def role_of(command: Optional[bytes]) -> Optional[str]:
    """`reader` for `... node search ...`, `writer` for `... node ingest ...`, None for
    any other command. An init process or a shell in front keeps the words, a shell
    that was given one string keeps them inside it."""
    if not command:
        return None
    words = command.replace(b"\0", b" ").decode("utf-8", "replace").split()
    for at, word in enumerate(words[:-1]):
        if word == "node" and words[at + 1] in _NODE_ROLES:
            return _NODE_ROLES[words[at + 1]]
    return None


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
         opener: Optional[Callable[..., Any]] = None, role: Optional[str] = None,
         command: Optional[bytes] = None) -> int:
    """role: the listener to probe; None reads it from `command`, the command line of
    the container's first process (None: `/proc/1/cmdline`)."""
    explicit = environ is not None
    environ = os.environ if environ is None else environ
    try:
        metrics = environ.get("TRAILGREP_NODE_METRICS_LISTEN")
        if role is None:
            # A caller that passes its own environment and no command asks about that
            # environment alone, not about the machine the check happens to run on.
            found = role_of(command if command is not None or explicit else command_line())
            role = found or ("writer" if metrics else "planner")
        listen = metrics if role == "writer" else environ.get("TRAILGREP_LISTEN")
        if role == "writer" and not listen:
            return 1
        url = health_url(listen, tls_on(environ, role))
    except ValueError as error:
        sys.stderr.write("%s\n" % error)
        return 1
    return 0 if check(url, opener) else 1


if __name__ == "__main__":
    sys.exit(main(role=sys.argv[1] if len(sys.argv) > 1 else None))
