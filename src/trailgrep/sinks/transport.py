"""Transports: the code that actually sends a built `Request`.

A transport is any callable `transport(request) -> Response`. Tests pass a fake. In
production `DefaultTransport` picks the sender for `request.kind`:

    http      http.client, connecting to the address that passed the SSRF check
    smtp      smtplib (inject `smtp_factory` in tests)
    socket    UDP, TCP or TLS sockets for syslog (inject `socket_factory` in tests)
    objstore  trailgrep.objstore (inject `store` in tests)

A transport raises `TransportError` when nothing came back (safe to retry) and
`PermanentTransportError` when retrying cannot help. It never follows redirects.
"""

import http.client
import os
import smtplib
import socket
import ssl
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from .errors import PermanentTransportError, TransportError, UrlNotAllowed
from .model import Request, Response
from .urlcheck import Resolver, resolve_checked

MAX_RESPONSE_BYTES = 64 * 1024


def _why(err: BaseException) -> str:
    """A short reason that never includes the URL or request content."""
    if isinstance(err, socket.timeout):
        return "timed out"
    reason = getattr(err, "strerror", None) or getattr(err, "reason", None) or ""
    name = type(err).__name__
    return "%s: %s" % (name, reason) if reason else name


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to a fixed address while sending the original Host header."""

    def __init__(self, host: str, port: int, address: str, timeout: float):
        http.client.HTTPConnection.__init__(self, host, port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """As above, with TLS verified against the original host name."""

    def __init__(self, host: str, port: int, address: str, timeout: float,
                 context: ssl.SSLContext):
        http.client.HTTPSConnection.__init__(self, host, port, timeout=timeout, context=context)
        self._address = address
        self._tls = context

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)


def _connection(scheme: str, host: str, port: int, address: str, timeout: float) -> Any:
    if scheme == "https":
        return _PinnedHTTPSConnection(host, port, address, timeout, ssl.create_default_context())
    return _PinnedHTTPConnection(host, port, address, timeout)


class HttpTransport(object):
    """Sends an HTTP request with `http.client`.

    `connection_factory(scheme, host, port, address, timeout)` returns an object with
    `request`, `getresponse` and `close`; tests replace it.
    """

    def __init__(self, resolver: Optional[Resolver] = None,
                 connection_factory: Optional[Callable[..., Any]] = None):
        self.resolver = resolver
        self.connection_factory = connection_factory or _connection

    def __call__(self, request: Request) -> Response:
        parts = urlsplit(request.url)
        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        port = parts.port or (443 if scheme == "https" else 80)
        # Raises UrlNotAllowed, which the delivery engine reports without retrying.
        address = resolve_checked(host, port, bool(request.meta.get("allow_private")),
                                  self.resolver)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        connection = self.connection_factory(scheme, host, port, address, request.timeout)
        try:
            connection.request(request.method, target, body=request.body,
                               headers=dict(request.headers))
            answer = connection.getresponse()
            body = answer.read(MAX_RESPONSE_BYTES)
            return Response(answer.status, dict(answer.getheaders()), body)
        except (OSError, http.client.HTTPException) as err:
            raise TransportError(_why(err))
        finally:
            try:
                connection.close()
            except Exception:
                pass


def _smtp(host: str, port: int, address: str, security: str, timeout: float) -> Any:
    """Open an SMTP connection to `address` while checking TLS against `host`."""
    context = ssl.create_default_context()
    if security == "tls":
        client = smtplib.SMTP_SSL(timeout=timeout, context=context)  # type: Any
    else:
        client = smtplib.SMTP(timeout=timeout)
    client._host = host  # smtplib verifies the certificate against this name
    client.connect(address, port)
    client.ehlo()
    if security == "starttls":
        client.starttls(context=context)
        client.ehlo()
    return client


class SmtpTransport(object):
    """Sends an email. `smtp_factory(host, port, address, security, timeout)` returns a
    connected client with `login`, `sendmail` and `quit`; tests replace it."""

    def __init__(self, smtp_factory: Optional[Callable[..., Any]] = None,
                 resolver: Optional[Resolver] = None):
        self.smtp_factory = smtp_factory or _smtp
        self.resolver = resolver

    def __call__(self, request: Request) -> Response:
        meta = request.meta
        address = resolve_checked(meta["host"], meta["port"], bool(meta.get("allow_private")),
                                  self.resolver, what="smtp_host")
        client = None
        try:
            client = self.smtp_factory(meta["host"], meta["port"], address, meta["security"],
                                       request.timeout)
            if meta.get("username"):
                client.login(meta["username"], meta.get("password") or "")
            refused = client.sendmail(meta["envelope_from"], meta["recipients"], request.body)
            note = "accepted for %d of %d recipients" % (
                len(meta["recipients"]) - len(refused or {}), len(meta["recipients"]))
            return Response(250, {}, note.encode("ascii"))
        except smtplib.SMTPNotSupportedError:
            raise PermanentTransportError("the SMTP server does not offer what the sink asks "
                                          "for (STARTTLS or login)")
        except smtplib.SMTPAuthenticationError as err:
            return Response(err.smtp_code, {}, b"authentication failed")
        except smtplib.SMTPRecipientsRefused:
            return Response(550, {}, b"every recipient was refused")
        except smtplib.SMTPSenderRefused as err:
            return Response(err.smtp_code, {}, b"the sender address was refused")
        except smtplib.SMTPResponseException as err:
            return Response(err.smtp_code, {}, bytes(err.smtp_error or b"")
                            if isinstance(err.smtp_error, (bytes, bytearray))
                            else str(err.smtp_error).encode("utf-8", "replace"))
        except ssl.SSLCertVerificationError:
            raise PermanentTransportError("the SMTP server's certificate could not be verified")
        except (OSError, smtplib.SMTPException) as err:
            raise TransportError(_why(err))
        finally:
            if client is not None:
                try:
                    client.quit()
                except Exception:
                    pass


class SocketTransport(object):
    """Sends bytes over UDP, TCP or TLS. `socket_factory(family, kind)` returns a socket;
    `tls_wrap(sock, host)` upgrades it. Tests replace both."""

    def __init__(self, socket_factory: Optional[Callable[..., Any]] = None,
                 tls_wrap: Optional[Callable[..., Any]] = None,
                 resolver: Optional[Resolver] = None):
        self.socket_factory = socket_factory or socket.socket
        self.tls_wrap = tls_wrap or (lambda sock, host: ssl.create_default_context()
                                     .wrap_socket(sock, server_hostname=host))
        self.resolver = resolver

    def __call__(self, request: Request) -> Response:
        meta = request.meta
        host, port, protocol = meta["host"], meta["port"], meta["protocol"]
        address = resolve_checked(host, port, bool(meta.get("allow_private")), self.resolver,
                                  what="host")
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
        sock = None
        try:
            sock = self.socket_factory(family, kind)
            sock.settimeout(request.timeout)
            if protocol == "udp":
                sock.sendto(request.body, (address, port))
            else:
                sock.connect((address, port))
                if protocol == "tls":
                    sock = self.tls_wrap(sock, host)
                sock.sendall(request.body)
            return Response(200, {}, ("sent %d bytes" % len(request.body)).encode("ascii"))
        except ssl.SSLCertVerificationError:
            raise PermanentTransportError("the receiver's certificate could not be verified")
        except OSError as err:
            raise TransportError(_why(err))
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


class ObjstoreTransport(object):
    """Writes the body through `trailgrep.objstore`. Pass `store` to use a given store."""

    def __init__(self, store: Any = None):
        self.store = store

    def _store(self, url: Optional[str]) -> Any:
        if self.store is not None:
            return self.store
        target = url or os.environ.get("TRAILGREP_OBJSTORE_URL")
        if not target:
            raise PermanentTransportError("no object store is configured: set the sink's url "
                                          "or TRAILGREP_OBJSTORE_URL")
        try:
            from trailgrep.objstore import open_store
        except ImportError:
            raise PermanentTransportError("trailgrep.objstore is not available")
        try:
            return open_store(target)
        except Exception as err:
            raise PermanentTransportError("the object store cannot be opened (%s)"
                                          % type(err).__name__)

    def __call__(self, request: Request) -> Response:
        store = self._store(request.meta.get("store_url"))
        key = request.meta["key"]
        data = request.body
        try:
            if request.meta.get("append"):
                try:
                    with store.open(key) as handle:
                        data = handle.read() + data
                except FileNotFoundError:
                    pass
            store.put(key, data)
        except ValueError as err:  # an invalid key
            raise PermanentTransportError("the object key was refused (%s)" % type(err).__name__)
        except Exception as err:
            raise TransportError(_why(err))
        return Response(200, {}, ("stored %d bytes" % len(data)).encode("ascii"))


class DefaultTransport(object):
    """Routes a request to the transport for its kind."""

    def __init__(self, http: Any = None, smtp: Any = None, sock: Any = None,
                 objstore: Any = None, resolver: Optional[Resolver] = None):
        self.senders = {
            "http": http or HttpTransport(resolver=resolver),
            "smtp": smtp or SmtpTransport(resolver=resolver),
            "socket": sock or SocketTransport(resolver=resolver),
            "objstore": objstore or ObjstoreTransport(),
        }

    def __call__(self, request: Request) -> Response:
        sender = self.senders.get(request.kind)
        if sender is None:
            raise PermanentTransportError("no transport for request kind %r" % request.kind)
        return sender(request)


__all__ = ["DefaultTransport", "HttpTransport", "SmtpTransport", "SocketTransport",
           "ObjstoreTransport", "UrlNotAllowed"]
