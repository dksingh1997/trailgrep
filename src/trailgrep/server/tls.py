"""HTTPS for the built-in server.

    context = make_context("/etc/trailgrep/tls/fullchain.crt", "/etc/trailgrep/tls/private")
    sock = context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)

`make_context` loads the certificate chain and its private key and refuses, with a
sentence that says what to fix, a file that cannot be read, a file that is not PEM and a
key that does not belong to the certificate. The server calls it before it binds, so a
wrong pair stops the start instead of failing every connection later.

Protocol settings: TLS 1.2 and 1.3 only, no compression, no session tickets for TLS 1.2,
forward-secret AEAD cipher suites for TLS 1.2 (TLS 1.3 suites are all AEAD), the server's
cipher order. There is no setting for any of this; a deployment that needs other
settings, client certificates or automatic renewal ends TLS in a reverse proxy instead
(see docs/site/operations/tls.md).

A certificate that was renewed on disk is picked up on restart.
"""

import os
import ssl
from typing import Any, Callable, List, Optional

__all__ = ["TlsError", "make_context", "check_files", "MIN_VERSION", "CIPHERS"]

MIN_VERSION = "TLSv1.2"
#: TLS 1.2 suites: ECDHE key exchange with AES-GCM or ChaCha20-Poly1305.
CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!DSS:!RC4:!3DES"


class TlsError(ValueError):
    """The certificate and key cannot be used. The message says which file and why."""


def check_files(cert: Optional[str], key: Optional[str]) -> List[str]:
    """Problems that can be seen without opening a TLS library: one of the two is
    missing, or a file is absent, is a folder, is empty or cannot be read."""
    problems = []  # type: List[str]
    if not cert and not key:
        return problems
    if not cert:
        return ["tls_key is set but tls_cert is not; set both (TRAILGREP_TLS_CERT and "
                "TRAILGREP_TLS_KEY) or neither"]
    if not key:
        return ["tls_cert is set but tls_key is not; set both (TRAILGREP_TLS_CERT and "
                "TRAILGREP_TLS_KEY) or neither"]
    for name, path in (("tls_cert", cert), ("tls_key", key)):
        if not os.path.exists(path):
            problems.append("%s %s does not exist" % (name, path))
        elif os.path.isdir(path):
            problems.append("%s %s is a folder; name the PEM file" % (name, path))
        elif not os.access(path, os.R_OK):
            problems.append("%s %s cannot be read by the user the server runs as" % (name, path))
        else:
            try:
                empty = os.path.getsize(path) == 0
            except OSError as err:
                problems.append("%s %s cannot be read: %s" % (name, path, err.strerror or err))
                continue
            if empty:
                problems.append("%s %s is empty" % (name, path))
    return problems


def _harden(context: Any) -> None:
    """Protocol settings that hold for every connection."""
    version = getattr(ssl, "TLSVersion", None)
    try:
        if version is None:
            raise AttributeError("no TLSVersion")
        context.minimum_version = version.TLSv1_2
    except (AttributeError, ValueError):  # an old TLS library: switch the old ones off
        for name in ("OP_NO_SSLv2", "OP_NO_SSLv3", "OP_NO_TLSv1", "OP_NO_TLSv1_1"):
            context.options |= getattr(ssl, name, 0)
    for name in ("OP_NO_COMPRESSION", "OP_CIPHER_SERVER_PREFERENCE", "OP_SINGLE_ECDH_USE",
                 "OP_SINGLE_DH_USE", "OP_NO_TICKET", "OP_NO_RENEGOTIATION"):
        context.options |= getattr(ssl, name, 0)
    try:
        context.set_ciphers(CIPHERS)
    except ssl.SSLError:
        pass  # a library without these names keeps its own defaults, minus old protocols
    try:
        context.set_alpn_protocols(["http/1.1"])
    except (NotImplementedError, AttributeError):
        pass
    context.verify_mode = ssl.CERT_NONE  # browsers and API clients send no certificate


def make_context(cert: str, key: str,
                 factory: Optional[Callable[[], Any]] = None) -> Any:
    """An `ssl.SSLContext` for the server side, with the pair loaded.

    factory: makes the bare context; tests pass a stand-in. Raises `TlsError`.
    """
    problems = check_files(cert, key)
    if problems:
        raise TlsError("; ".join(problems))
    if factory is None:
        def factory() -> Any:
            return ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context = factory()
    _harden(context)
    asked = []  # type: List[bool]

    def no_passphrase() -> str:
        # Without this the TLS library would stop and ask on the terminal, and a server
        # started by a service manager would hang there.
        asked.append(True)
        return ""

    try:
        context.load_cert_chain(cert, key, no_passphrase)
    except ssl.SSLError as err:
        if asked:
            raise TlsError(_passphrase(key))
        raise TlsError(_explain(err, cert, key))
    except OSError as err:
        raise TlsError("the TLS certificate %s or its key %s cannot be read: %s"
                       % (cert, key, err.strerror or err))
    return context


def _passphrase(key: str) -> str:
    return ("the TLS key %s is protected by a passphrase, which the server cannot ask "
            "for. Remove it with: openssl pkey -in <key> -out <key without passphrase>"
            % key)


def _explain(err: Exception, cert: str, key: str) -> str:
    """One sentence for what the TLS library said."""
    said = getattr(err, "strerror", None) or getattr(err, "reason", None)
    if not said and getattr(err, "args", None):
        said = err.args[-1]
    text = " ".join(str(said or err).split())
    lowered = text.lower()
    if "key_values_mismatch" in lowered or "key values mismatch" in lowered \
            or "mismatch" in lowered:
        return ("the TLS key %s does not belong to the certificate %s. Point tls_key at "
                "the private key the certificate was issued for" % (key, cert))
    if "bad_password" in lowered or "bad decrypt" in lowered or "password" in lowered \
            or "passphrase" in lowered:
        return _passphrase(key)
    if "pem" in lowered or "no start line" in lowered or "asn1" in lowered:
        return ("the TLS certificate %s or its key %s is not a PEM file (%s). The "
                "certificate file holds the server certificate first, then any "
                "intermediates; the key file holds the private key" % (cert, key, text))
    return "the TLS certificate %s and key %s cannot be loaded: %s" % (cert, key, text)
