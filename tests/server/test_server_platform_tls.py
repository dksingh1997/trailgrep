"""HTTPS in the built-in server: loading the certificate and key, refusing a pair that
cannot be used before anything listens, protocol settings, `Secure` cookies and HSTS.

No test opens a socket. A real handshake is run through `ssl.MemoryBIO` when the
`openssl` program is there to make a throwaway certificate; the files are not named
`.pem` or `.key` so that nothing mistakes them for real credentials."""

import io
import os
import shutil
import ssl
import subprocess

import pytest
from server_testlib import SECRET_KEY, Client, header, headers_named, make_app

from trailgrep.server import httpd
from trailgrep.server.config import ConfigError, load_config
from trailgrep.server.main import main
from trailgrep.server.tls import CIPHERS, TlsError, check_files, make_context

OPENSSL = shutil.which("openssl")
needs_openssl = pytest.mark.skipif(OPENSSL is None, reason="the openssl program is not installed")


def make_pair(folder, name, passphrase=None):
    """A self-signed certificate for trailgrep.example.com and its key, made by openssl."""
    cert, key = str(folder / (name + ".crt")), str(folder / (name + "-key.txt"))
    command = [OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-keyout", key, "-out", cert,
               "-days", "2", "-subj", "/CN=trailgrep.example.com"]
    command.extend(["-passout", "pass:" + passphrase] if passphrase else ["-nodes"])
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=60)
    return cert, key


def placeholders(folder):
    """Two readable files that only look like a pair. Enough where nothing loads them."""
    cert, key = folder / "server.crt", folder / "server-key.txt"
    cert.write_text("not a certificate")
    key.write_text("not a key")
    return str(cert), str(key)


class FakeContext(object):
    """Stands in for `ssl.SSLContext` and remembers what was asked of it."""

    def __init__(self, error=None, ask=False):
        self.options = 0
        self.minimum_version = None
        self.verify_mode = None
        self.ciphers = None
        self.alpn = None
        self.loaded = None
        self.error = error
        self.ask = ask
        self.wrapped = []

    def set_ciphers(self, text):
        self.ciphers = text

    def set_alpn_protocols(self, names):
        self.alpn = list(names)

    def load_cert_chain(self, cert, key, password=None):
        self.loaded = (cert, key)
        if self.ask:
            assert password() == ""        # the server never waits at a prompt
        if self.error is not None:
            raise self.error

    def wrap_socket(self, sock, **options):
        self.wrapped.append((sock, options))
        return ("wrapped", sock)


# -- the files -----------------------------------------------------------------------------

def test_check_files_names_what_is_wrong(tmp_path):
    cert, key = placeholders(tmp_path)
    assert check_files(None, None) == [] and check_files(cert, key) == []
    assert "tls_cert is set but tls_key is not" in check_files(cert, None)[0]
    assert "tls_key is set but tls_cert is not" in check_files(None, key)[0]
    missing = str(tmp_path / "absent.crt")
    assert check_files(missing, key) == ["tls_cert %s does not exist" % missing]
    assert "is a folder" in check_files(str(tmp_path), key)[0]
    empty = tmp_path / "empty-key.txt"
    empty.write_text("")
    assert check_files(cert, str(empty)) == ["tls_key %s is empty" % empty]


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read every file")
def test_a_file_the_server_cannot_read_is_refused(tmp_path):
    cert, key = placeholders(tmp_path)
    os.chmod(key, 0o000)
    try:
        with pytest.raises(TlsError) as caught:
            make_context(cert, key, FakeContext)
        assert "cannot be read by the user the server runs as" in str(caught.value)
    finally:
        os.chmod(key, 0o600)


def test_make_context_sets_the_protocol_and_loads_the_pair(tmp_path):
    cert, key = placeholders(tmp_path)
    made = []

    def factory():
        made.append(FakeContext(ask=True))
        return made[-1]

    context = make_context(cert, key, factory)
    assert context is made[0] and context.loaded == (cert, key)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert context.ciphers == CIPHERS
    assert CIPHERS.startswith("ECDHE+AESGCM:ECDHE+CHACHA20") and "!RC4" in CIPHERS
    assert context.alpn == ["http/1.1"]
    assert context.verify_mode == ssl.CERT_NONE
    for name in ("OP_NO_COMPRESSION", "OP_CIPHER_SERVER_PREFERENCE", "OP_NO_TICKET"):
        flag = getattr(ssl, name, 0)       # 0 where the TLS library has no such switch
        assert context.options & flag == flag


@pytest.mark.parametrize("reason, words", [
    ("[X509: KEY_VALUES_MISMATCH] key values mismatch", "does not belong to the certificate"),
    ("[SSL] PEM lib (_ssl.c:4065)", "is not a PEM file"),
    ("[PEM: NO_START_LINE] no start line", "is not a PEM file"),
    ("something else entirely", "cannot be loaded: something else entirely"),
])
def test_what_the_tls_library_says_becomes_a_sentence(tmp_path, reason, words):
    cert, key = placeholders(tmp_path)
    with pytest.raises(TlsError) as caught:
        make_context(cert, key, lambda: FakeContext(error=ssl.SSLError(reason)))
    assert words in str(caught.value) and key in str(caught.value)


def test_a_key_with_a_passphrase_is_refused_not_prompted_for(tmp_path):
    cert, key = placeholders(tmp_path)
    with pytest.raises(TlsError) as caught:
        make_context(cert, key, lambda: FakeContext(error=ssl.SSLError("bad decrypt"), ask=True))
    assert "protected by a passphrase" in str(caught.value)
    assert "openssl pkey" in str(caught.value)


# -- a real pair ---------------------------------------------------------------------------

def handshake_in_memory(server_context, client_context):
    """Run a TLS handshake between two contexts through memory. Returns the two ends."""
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    server = server_context.wrap_bio(to_server, to_client, server_side=True)
    client = client_context.wrap_bio(to_client, to_server, server_hostname="trailgrep.example.com")
    done = {"client": False, "server": False}
    for _ in range(20):
        for name, end in (("client", client), ("server", server)):
            if done[name]:
                continue
            try:
                end.do_handshake()
                done[name] = True
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                pass
        if all(done.values()):
            return server, client
    raise AssertionError("the handshake did not finish")


def client_context(maximum=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if maximum is not None:
        context.maximum_version = maximum
    return context


@needs_openssl
def test_a_real_pair_loads_and_speaks_tls_1_2_or_newer(tmp_path):
    cert, key = make_pair(tmp_path, "one")
    context = make_context(cert, key)
    assert isinstance(context, ssl.SSLContext)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    server, client = handshake_in_memory(context, client_context())
    assert server.version() in ("TLSv1.2", "TLSv1.3")
    assert client.cipher()[0].startswith(("ECDHE", "TLS_"))
    assert client.selected_alpn_protocol() in (None, "http/1.1")


@needs_openssl
def test_a_client_that_only_speaks_tls_1_1_is_refused(tmp_path):
    cert, key = make_pair(tmp_path, "one")
    context = make_context(cert, key)
    with pytest.raises(ssl.SSLError):
        handshake_in_memory(context, client_context(ssl.TLSVersion.TLSv1_1))


@needs_openssl
def test_a_key_of_another_certificate_is_refused(tmp_path):
    cert, _ = make_pair(tmp_path, "one")
    _, other_key = make_pair(tmp_path, "two")
    with pytest.raises(TlsError) as caught:
        make_context(cert, other_key)
    assert "does not belong to the certificate" in str(caught.value)
    assert other_key in str(caught.value) and cert in str(caught.value)


@needs_openssl
def test_a_real_passphrase_key_and_a_file_that_is_not_pem_are_refused(tmp_path):
    cert, key = make_pair(tmp_path, "locked", passphrase="walnut-tram")
    with pytest.raises(TlsError) as caught:
        make_context(cert, key)
    assert "protected by a passphrase" in str(caught.value)

    good_cert, _ = make_pair(tmp_path, "one")
    _, text_key = placeholders(tmp_path)
    with pytest.raises(TlsError) as caught:
        make_context(good_cert, text_key)
    assert "is not a PEM file" in str(caught.value) or "cannot be loaded" in str(caught.value)


# -- settings ------------------------------------------------------------------------------

def test_tls_settings_from_the_environment_and_the_config_file(tmp_path):
    cert, key = placeholders(tmp_path)
    config = load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "d"), "TRAILGREP_TLS_CERT": cert,
                          "TRAILGREP_TLS_KEY": key})
    assert config.tls == (cert, key) and config.secure is True
    assert config["public_url"] == "https://127.0.0.1:8280"
    assert config.to_public()["tls"] is True
    assert config.sources["tls_cert"] == "TRAILGREP_TLS_CERT"

    path = tmp_path / "trailgrep.yaml"
    path.write_text("data_dir: %s\ntls_cert: %s\ntls_key: %s\n" % (tmp_path / "d", cert, key))
    from_file = load_config({}, str(path))
    assert from_file.tls == (cert, key) and from_file.sources["tls_key"] == "config file"

    plain = load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "d")})
    assert plain.tls is None and plain.secure is False
    assert plain["public_url"] == "http://127.0.0.1:8280" and plain.to_public()["tls"] is False
    proxied = load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "d"),
                           "TRAILGREP_PUBLIC_URL": "https://trailgrep.example.com"})
    assert proxied.tls is None and proxied.secure is True


def test_half_a_pair_is_a_settings_error(tmp_path):
    cert, key = placeholders(tmp_path)
    for env, words in (({"TRAILGREP_TLS_CERT": cert}, "tls_cert is set but tls_key is not"),
                       ({"TRAILGREP_TLS_KEY": key}, "tls_key is set but tls_cert is not")):
        env["TRAILGREP_DATA_DIR"] = str(tmp_path / "d")
        with pytest.raises(ConfigError) as caught:
            load_config(env)
        assert words in str(caught.value)


# -- starting ------------------------------------------------------------------------------

def run_main(argv, env, **more):
    out = io.StringIO()
    served = []
    code = main(argv, env, out, lambda app, ready: served.append(app) or ready(None), **more)
    return code, out.getvalue(), served


def test_the_server_refuses_to_start_on_an_unreadable_or_mismatched_pair(tmp_path):
    cert, key = placeholders(tmp_path)
    env = {"TRAILGREP_DATA_DIR": str(tmp_path / "data"), "TRAILGREP_SECRET_KEY": SECRET_KEY}

    code, text, served = run_main(["serve", "--tls-cert", str(tmp_path / "absent.crt"),
                                   "--tls-key", key], env)
    assert code == 2 and served == []
    assert text.startswith("Trailgrep cannot start: tls_cert ") and "does not exist" in text

    def mismatch(cert_path, key_path):
        return make_context(cert_path, key_path, lambda: FakeContext(
            error=ssl.SSLError("[X509: KEY_VALUES_MISMATCH] key values mismatch")))

    code, text, served = run_main(["serve"], dict(env, TRAILGREP_TLS_CERT=cert, TRAILGREP_TLS_KEY=key),
                                  tls_factory=mismatch)
    assert code == 2 and served == []
    assert "Trailgrep cannot start: the TLS key %s does not belong to the certificate" % key in text
    assert not os.path.exists(str(tmp_path / "data" / "trailgrep.db"))    # nothing was opened

    code, text, served = run_main(["check"], dict(env, TRAILGREP_TLS_CERT=cert, TRAILGREP_TLS_KEY=key),
                                  tls_factory=mismatch)
    assert code == 2 and "does not belong" in text

    code, text, served = run_main(["serve", "--tls-cert", cert], env)
    assert code == 2 and "tls_cert is set but tls_key is not" in text


def test_the_start_up_text_says_whether_tls_is_on(tmp_path):
    cert, key = placeholders(tmp_path)
    env = {"TRAILGREP_DATA_DIR": str(tmp_path / "data"), "TRAILGREP_SECRET_KEY": SECRET_KEY}
    code, text, served = run_main(["serve"], dict(env, TRAILGREP_TLS_CERT=cert, TRAILGREP_TLS_KEY=key),
                                  tls_factory=lambda *pair: FakeContext())
    assert code == 0 and len(served) == 1
    assert "TLS      on, certificate %s" % cert in text and "https://127.0.0.1:8280" in text

    code, text, _ = run_main(["serve", "--listen", "0.0.0.0:8280"], env)
    assert code == 0 and "TLS      off, and the server listens beyond this machine" in text
    code, text, _ = run_main(["serve", "--listen", "0.0.0.0:8280", "--public-url",
                              "https://trailgrep.example.com"], env)
    assert code == 0 and "TLS      off" not in text
    code, text, _ = run_main(["serve"], env)
    assert code == 0 and "TLS " not in text       # loopback only: nothing to warn about


class FakeServer(object):
    made = []

    def __init__(self, address, handler):
        self.address, self.handler = address, handler
        self.tls_context = None
        FakeServer.made.append(self)


def test_make_server_loads_the_pair_before_it_binds(tmp_path, monkeypatch):
    cert, key = placeholders(tmp_path)
    app = make_app(tmp_path, config={"tls_cert": cert, "tls_key": key})
    try:
        FakeServer.made = []
        fake = FakeContext()
        monkeypatch.setattr(httpd, "make_context", lambda *args: fake)
        server = httpd.make_server(app, server_class=FakeServer)
        assert server.tls_context is fake and server.address == ("127.0.0.1", 8280)
        assert server.handler.gateway.secure is True

        def refuse(*args):
            raise TlsError("the TLS key does not belong to the certificate")
        monkeypatch.setattr(httpd, "make_context", refuse)
        FakeServer.made = []
        with pytest.raises(TlsError):
            httpd.make_server(app, server_class=FakeServer)
        assert FakeServer.made == []           # no socket was asked for
    finally:
        app.close()


def test_a_plain_server_has_no_tls_context(tmp_path):
    app = make_app(tmp_path)
    try:
        assert httpd.tls_context(app) is None
        server = httpd.make_server(app, server_class=FakeServer)
        assert server.tls_context is None and server.handler.gateway.secure is False
    finally:
        app.close()


class Listener(object):
    def __init__(self):
        self.connection = object()

    def accept(self):
        return self.connection, ("198.51.100.9", 50000)


class Accepting(object):
    def __init__(self, context):
        self.socket = Listener()
        self.tls_context = context


def test_accepted_connections_are_wrapped_without_blocking_the_accept_loop():
    context = FakeContext()
    server = Accepting(context)
    connection, address = httpd._Server.get_request(server)
    assert connection == ("wrapped", server.socket.connection)
    assert address == ("198.51.100.9", 50000)
    assert context.wrapped[0][1] == {"server_side": True, "do_handshake_on_connect": False}
    plain = Accepting(None)
    assert httpd._Server.get_request(plain)[0] is plain.socket.connection


class Shaking(object):
    def __init__(self, error=None):
        self.error, self.calls = error, 0

    def do_handshake(self):
        self.calls += 1
        if self.error is not None:
            raise self.error


def test_the_handshake_runs_on_the_handler_and_a_bad_one_is_dropped_in_one_line():
    logs = []
    assert httpd.handshake(object(), logs.append, "198.51.100.9") is True      # plain HTTP
    good = Shaking()
    assert httpd.handshake(good, logs.append, "198.51.100.9") is True and good.calls == 1
    assert logs == []
    for error in (ssl.SSLError("[SSL: HTTP_REQUEST] http request"), OSError("timed out")):
        assert httpd.handshake(Shaking(error), logs.append, "198.51.100.9") is False
    assert len(logs) == 2
    assert all(line.startswith("TLS handshake with 198.51.100.9 failed: ") for line in logs)


class RefusingSocket(object):
    """A connection whose TLS handshake fails; nothing may be read from it."""

    def __init__(self):
        self.sent = b""

    def do_handshake(self):
        raise ssl.SSLError("[SSL: WRONG_VERSION_NUMBER] wrong version number")

    def makefile(self, *args, **kwargs):
        return io.BytesIO(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")

    def sendall(self, data):
        self.sent += bytes(data)

    def settimeout(self, value):
        pass

    def setsockopt(self, *args):
        pass


def test_the_handler_serves_nothing_after_a_failed_handshake(tmp_path, logs):
    app = make_app(tmp_path, logs)
    try:
        handler = type("TestHandler", (httpd.Handler,), {"gateway": httpd.Gateway(app)})
        sock = RefusingSocket()
        handler(sock, ("198.51.100.9", 54321), None)
        assert sock.sent == b""
        assert any("TLS handshake with 198.51.100.9 failed" in line for line in logs)
    finally:
        app.close()


# -- cookies and HSTS ----------------------------------------------------------------------

def cookies_of(response):
    return headers_named(response, "set-cookie")


@pytest.mark.parametrize("settings, secure", [
    ("tls", True), ("https", True), ("plain", False)])
def test_cookies_are_secure_and_hsts_is_sent_only_over_https(tmp_path, settings, secure):
    cert, key = placeholders(tmp_path)
    config = {"tls": {"tls_cert": cert, "tls_key": key},
              "https": {"public_url": "https://trailgrep.example.com"}, "plain": {}}[settings]
    app = make_app(tmp_path, config=config)
    try:
        client = Client(app)
        made = client.setup()
        assert made.status == 201
        cookies = cookies_of(made)
        assert len(cookies) >= 2
        for cookie in cookies:
            assert ("; Secure" in cookie) is secure, cookie
        hsts = header(made, "strict-transport-security")
        health = header(client.get("/healthz"), "strict-transport-security")
        missing = header(client.get("/v1/nothing-here"), "strict-transport-security")
        if secure:
            assert hsts == health == missing == "max-age=31536000"
        else:
            assert hsts is None and health is None and missing is None
        out = client.post("/v1/auth/logout")
        assert all(("; Secure" in cookie) is secure for cookie in cookies_of(out))
    finally:
        app.close()


def test_pages_and_refusals_from_the_gateway_carry_hsts_too(tmp_path):
    cert, key = placeholders(tmp_path)
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text("<html>trailgrep</html>")
    app = make_app(tmp_path, config={"tls_cert": cert, "tls_key": key, "web_dir": str(web)})
    try:
        gateway = httpd.Gateway(app)
        page = gateway.respond("GET", "/", {})
        assert page.status == 200 and header(page, "strict-transport-security")
        refused = gateway.respond("POST", "/v1/auth/login", {"content-length": "99999999999"},
                                  io.BytesIO(b""))
        assert refused.status == 413 and header(refused, "strict-transport-security")
    finally:
        app.close()
