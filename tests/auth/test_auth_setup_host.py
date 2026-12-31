"""First-run setup from the machine itself is for a request that names this server.

Without an admin API key the first administrator is created from the machine the server
runs on. A page of another site, opened in a browser on that machine, can reach the
server under a name of its own that it points at 127.0.0.1 (DNS rebinding): the request
comes from the loopback address, and its `Origin` is the `Host` it was sent to. So being
local is not enough: the `Host` has to name this server. Through the whole server
(`App.handle`); nothing opens a socket."""

import auth_flowlib as flow
import pytest
from auth_flowlib import PASSWORD, Client, error_code
from server_testlib import SECRET_KEY

from trailgrep.auth.firstrun import names_this_server

LOCAL = "127.0.0.1"
OWNER = "owner@example.com"
THEIRS = "attacker.example:8280"


def make(tmp_path, clock, env=None, **options):
    variables = {"TRAILGREP_SECRET_KEY": SECRET_KEY}
    variables.update(env or {})
    return flow.make_app(tmp_path, clock=clock, env=variables, **options)


def claim(app, host=None, origin=None, ip=LOCAL, **more):
    headers = {}
    if host is not None:
        headers["Host"] = host
    if origin is not None:
        headers["Origin"] = origin
    body = dict({"username": OWNER, "password": PASSWORD}, **more)
    return Client(app, ip=ip).post("/v1/auth/setup", body, headers=headers or None)


def setup_events(app):
    return [(event["outcome"], event["detail"].get("proof") or event["detail"].get("code"))
            for event in flow.audit_events(app) if event["action"] == "auth.setup"]


def test_a_page_of_another_site_that_points_its_name_here_gets_no_administrator(app):
    refused = claim(app, host=THEIRS, origin="http://" + THEIRS)
    assert refused.status == 403 and error_code(refused) == "setup_not_local"
    assert not any(name.lower() == "set-cookie" for name, _ in refused.headers)
    assert app.first_run is True
    assert setup_events(app) == [("denied", "setup_not_local")]


@pytest.mark.parametrize("host", [THEIRS, "attacker.example", "127.0.0.1.attacker.example:8280",
                                  "localhost.attacker.example", "192.0.2.9:8280",
                                  "attacker.example:8280, localhost", "user@localhost",
                                  "localhost/x", ""])
def test_a_host_that_is_not_this_server_is_refused_without_an_origin_too(app, host):
    refused = claim(app, host=host)
    assert refused.status == 403 and error_code(refused) == "setup_not_local"
    assert app.first_run is True


@pytest.mark.parametrize("host", ["127.0.0.1:8280", "127.0.0.1", "localhost:8280", "LOCALHOST",
                                  "localhost.:8280", "[::1]:8280", "[::1]", "127.8.9.1:80"])
def test_the_names_of_the_machine_itself_are_taken(app, host):
    done = claim(app, host=host, origin="http://" + host)
    assert done.status == 201, done.data()
    assert app.first_run is False
    assert setup_events(app) == [("success", "local")]


def test_a_request_without_a_host_is_no_browser_and_is_taken(app):
    assert claim(app).status == 201


def test_the_public_url_of_the_server_is_a_name_of_it(tmp_path, clock):
    app = make(tmp_path, clock, config={"public_url": "https://logs.example.com"})
    try:
        assert claim(app, host=THEIRS).status == 403
        done = claim(app, host="logs.example.com", origin="https://logs.example.com")
        assert done.status == 201, done.data()
    finally:
        app.close()


def test_with_the_admin_key_the_host_decides_nothing(tmp_path, clock):
    key = "tgk_" + "ab" * 16
    app = make(tmp_path, clock, {"TRAILGREP_ADMIN_API_KEY": key})
    try:
        done = claim(app, host=THEIRS, ip="198.51.100.7", bootstrap_key=key)
        assert done.status == 201, done.data()
    finally:
        app.close()


def test_from_anywhere_the_host_decides_nothing(tmp_path, clock):
    app = make(tmp_path, clock, {"TRAILGREP_SETUP_FROM_ANYWHERE": "true"})
    try:
        assert claim(app, host=THEIRS, ip="198.51.100.7").status == 201
    finally:
        app.close()


def test_the_status_says_so_before_the_form_is_sent(app):
    def allowed(host):
        answer = Client(app, ip=LOCAL).get("/v1/auth/status",
                                           headers={"Host": host} if host else None)
        assert answer.status == 200, answer.data()
        return answer.json_body()["setup"]["allowed_from_this_address"]
    assert allowed("localhost:8280") is True and allowed(None) is True
    assert allowed(THEIRS) is False


@pytest.mark.parametrize("host, listen, public_url, named", [
    (None, None, None, True),
    ("localhost:1", None, None, True),
    ("siem.internal:8280", "siem.internal:8280", None, True),
    ("siem.internal:8280", "0.0.0.0:8280", None, False),
    ("10.0.0.5:8280", "10.0.0.5:8280", None, True),
    ("other:8280", "10.0.0.5:8280", "http://other:8280/", True),
    ("other:8280", "10.0.0.5:8280", "http://another:8280/", False),
    ("[::1", None, None, False),
])
def test_what_names_this_server(host, listen, public_url, named):
    assert names_this_server(host, listen, public_url) is named
