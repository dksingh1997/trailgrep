"""Container health check: GET /healthz on the address the container's process listens on.

Exits 0 when it answers 200, 1 otherwise. Standard library only, so the image needs no
curl. A wildcard bind address is replaced by the loopback address.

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
HTTPS, as it listens.

Where it is probed is the address that process took, which is not one variable for all:

    reader    `--listen` of its command, 127.0.0.1:8291 without one. A search node does
              not read TRAILGREP_LISTEN, and the image sets that to the API server's
              address, so the variable is asked only when the command does not say:
              it cannot be read, a wrapper script hides it, or a shell fills the
              address in. With neither, the default of a search node.
    planner   `--listen` of its command, which wins over the setting in the server
              too; else TRAILGREP_LISTEN (default 127.0.0.1:8280).
    writer    TRAILGREP_NODE_METRICS_LISTEN. A writer has no listener of its own and is
              unhealthy without one.
"""

import os
import ssl
import sys
import urllib.request
from typing import Any, Callable, Dict, List, Optional

DEFAULT_LISTEN = "127.0.0.1:8280"
#: Where `trailgrep node search` listens when its command gives no `--listen`.
READER_LISTEN = "127.0.0.1:8291"
WILDCARDS = ("", "0.0.0.0", "::", "[::]", "*")
ROLES = ("planner", "reader", "writer")
#: The command line of the process the container was started for.
COMMAND = "/proc/1/cmdline"
_NODE_ROLES = {"search": "reader", "ingest": "writer"}
#: The words of the command that has a listener of its own, and takes `--listen` for it.
_LISTENERS = {"reader": ("node", "search"), "planner": ("serve",)}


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


def _words(command: Optional[bytes]) -> List[str]:
    """An init process or a shell in front keeps the words of the command, a shell that
    was given one string keeps them inside it."""
    if not command:
        return []
    return command.replace(b"\0", b" ").decode("utf-8", "replace").split()


def role_of(command: Optional[bytes]) -> Optional[str]:
    """`reader` for `... node search ...`, `writer` for `... node ingest ...`, None for
    any other command."""
    words = _words(command)
    for at, word in enumerate(words[:-1]):
        if word == "node" and words[at + 1] in _NODE_ROLES:
            return _NODE_ROLES[words[at + 1]]
    return None


def _address(text: str) -> Optional[str]:
    """`text` when it is a `host:port` written out, None for anything else: a name a
    shell has yet to fill in tells the check nothing."""
    text = text.rstrip(";").strip("'\"")
    host, _, port = text.rpartition(":")
    if not port.isdigit() or int(port) > 65535 or any(sign in host for sign in "$`'\"\\"):
        return None
    return text


def listen_of(command: Optional[bytes], role: str) -> Optional[str]:
    """Where the command of the container says the listener of `role` is; None when it
    does not say.

    `trailgrep node search --listen HOST:PORT` and `trailgrep serve --listen HOST:PORT`
    say it (`--listen=HOST:PORT` as well; the last one given counts, as in the command).
    A search node without `--listen` is on READER_LISTEN and reads no variable, so its
    command says that. The API server without it reads TRAILGREP_LISTEN, so its command
    says nothing. Neither does a command of another role (a writer takes no `--listen`),
    one that cannot be read, or an address that is not written out in it."""
    name = _LISTENERS.get(role)
    words = _words(command)
    if not name or not words:
        return None
    for at in range(len(words) - len(name) + 1):
        if tuple(words[at:at + len(name)]) == name:
            options = words[at + len(name):]
            break
    else:
        return None
    given = None  # type: Optional[str]
    for at, word in enumerate(options):
        if word == "--listen":
            given = options[at + 1] if at + 1 < len(options) else ""
        elif word.startswith("--listen="):
            given = word[len("--listen="):]
    if given is None:
        return READER_LISTEN if role == "reader" else None
    return _address(given)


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
        # A caller that passes its own environment and no command asks about that
        # environment alone, not about the machine the check happens to run on.
        if command is None and not explicit:
            command = command_line()
        if role is None:
            role = role_of(command) or ("writer" if metrics else "planner")
        if role == "writer":
            listen = metrics
            if not listen:
                return 1
        else:
            # The address the process took: the one its command gives it before the
            # variable, which a search node does not read at all (see the module).
            listen = listen_of(command, role) or environ.get("TRAILGREP_LISTEN") \
                or (READER_LISTEN if role == "reader" else DEFAULT_LISTEN)
        url = health_url(listen, tls_on(environ, role))
    except ValueError as error:
        sys.stderr.write("%s\n" % error)
        return 1
    return 0 if check(url, opener) else 1


if __name__ == "__main__":
    sys.exit(main(role=sys.argv[1] if len(sys.argv) > 1 else None))
