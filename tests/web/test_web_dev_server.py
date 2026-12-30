"""The development server (web/dev_server.py): static files, security headers, the proxy,
and --demo, which answers /v1 with the real server in process.

`handle_request` is called directly; nothing here opens a socket.
"""

import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEB = os.path.join(ROOT, "web")
if WEB not in sys.path:
    sys.path.insert(0, WEB)

import dev_server  # noqa: E402
from mock_api import MockApi  # noqa: E402


@pytest.fixture(scope="module")
def app():
    return dev_server.App(mock=MockApi(os.path.join(WEB, "mock")))


def get(app, target, method="GET", headers=None, body=b""):
    return dev_server.handle_request(app, method, target, headers or {}, body)


def test_index_and_assets_are_served_with_the_right_types(app):
    index = get(app, "/")
    assert index.status == 200 and index.header("Content-Type") == "text/html; charset=utf-8"
    assert b'<script type="module" src="app.js">' in index.body
    assert get(app, "/index.html").body == index.body
    assert get(app, "/app.js").header("Content-Type") == "text/javascript; charset=utf-8"
    art = get(app, "/styles/art/lake.jpg")
    assert art.status == 200 and art.header("Content-Type") == "image/jpeg"
    assert art.body.startswith(b"\xff\xd8") and len(art.body) < 240000
    for name in ("ice", "dune"):
        assert get(app, "/styles/art/%s.jpg" % name).status == 404
    assert get(app, "/lib/api.js?v=1").status == 200
    assert get(app, "/styles/tokens.css").header("Content-Type") == "text/css; charset=utf-8"
    assert get(app, "/favicon.svg").header("Content-Type") == "image/svg+xml"
    assert get(app, "/healthz").body == b"ok\n"


def test_every_response_carries_the_security_headers(app):
    for target in ("/", "/app.js", "/nope", "/v1/me", "/v1/nope", "/healthz"):
        response = get(app, target)
        csp = response.header("Content-Security-Policy")
        assert csp == dev_server.CSP, target
        assert response.header("X-Content-Type-Options") == "nosniff"
        assert response.header("X-Frame-Options") == "DENY"
        assert response.header("Referrer-Policy") == "no-referrer"
        assert response.header("Cache-Control") == "no-store"


def test_the_policy_is_strict():
    policy = dict((part.split()[0], part.split()[1:]) for part in dev_server.CSP.split("; "))
    assert policy["default-src"] == ["'none'"]
    assert policy["script-src"] == ["'self'"] and policy["style-src"] == ["'self'"]
    assert policy["connect-src"] == ["'self'"] and policy["frame-ancestors"] == ["'none'"] and policy["base-uri"] == ["'none'"]
    assert "unsafe" not in dev_server.CSP and "*" not in dev_server.CSP and "data:" not in dev_server.CSP


@pytest.mark.parametrize("target", [
    "/dev_server.py", "/mock_api.py", "/mock/_events.json", "/mock/GET_v1_me.json", "/mockgen/build.py", "/README.md",
    "/../pyproject.toml", "/%2e%2e/pyproject.toml", "/lib/../../pyproject.toml", "/styles/..%2f..%2fpyproject.toml",
    "/..%5cpyproject.toml", "/.hidden", "/lib/.secret.js", "/__pycache__/dev_server.cpython-39.pyc", "/lib/", "/lib",
    "/app.js%00.css", "//etc/hosts", "/nope.js",
])
def test_private_and_outside_files_are_not_served(app, target):
    response = get(app, target)
    assert response.status == 404
    assert response.body == b"Not found.\n"


def test_a_symbolic_link_out_of_the_root_is_refused(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (root / "ok.js").write_text("export {};")
    outside = tmp_path / "outside.js"
    outside.write_text("secret")
    os.symlink(str(outside), str(root / "leak.js"))
    small = dev_server.App(root=str(root))
    assert get(small, "/ok.js").status == 200
    assert get(small, "/leak.js").status == 404


def test_methods(app):
    assert get(app, "/", method="POST").status == 405
    head = get(app, "/", method="HEAD")
    assert head.status == 200 and head.body == b""


def test_mock_api_is_reached_through_the_server(app):
    me = get(app, "/v1/me", headers={"Cookie": "trailgrep_mock_role=analyst"})
    assert me.status == 200 and me.json()["mock"]["role"] == "analyst"
    listing = get(app, "/v1/alerts?status=open&limit=2")
    assert len(listing.json()["items"]) == 2
    posted = get(app, "/v1/query", method="POST", headers={"x-csrf-token": "mock-csrf-token"}, body=b'{"query": "| count", "start": "-7d"}')
    assert posted.json()["columns"] == ["count"]
    too_big = get(app, "/v1/query", method="POST", headers={"x-csrf-token": "mock-csrf-token"}, body=b"x" * (dev_server.MAX_BODY + 1))
    assert too_big.status == 413


def test_without_an_api_the_error_says_what_to_do():
    response = get(dev_server.App(), "/v1/me")
    assert response.status == 503
    assert "--mock" in response.json()["error"]["message"]


def test_proxy_forwards_only_the_headers_it_should():
    seen = {}

    def transport(method, url, headers, body):
        seen.update({"method": method, "url": url, "headers": headers, "body": body})
        return 201, [("Content-Type", "application/json"), ("Set-Cookie", "trailgrep_session=abc; HttpOnly"), ("Server", "x"),
                     ("Content-Security-Policy", "default-src *")], b'{"ok": true}'

    app = dev_server.App(api_url="http://127.0.0.1:8280/", transport=transport)
    response = get(app, "/v1/rules?status=active", method="POST", body=b'{"a": 1}',
                   headers={"Cookie": "trailgrep_session=abc", "X-CSRF-Token": "t", "Content-Type": "application/json", "Host": "evil", "X-Forwarded-For": "1.2.3.4"})
    assert seen["url"] == "http://127.0.0.1:8280/v1/rules?status=active" and seen["method"] == "POST" and seen["body"] == b'{"a": 1}'
    assert sorted(k.lower() for k in seen["headers"]) == ["content-type", "cookie", "x-csrf-token"]
    assert response.status == 201 and response.json() == {"ok": True}
    assert response.header("Set-Cookie") == "trailgrep_session=abc; HttpOnly"
    assert response.header("Server") is None
    assert response.header("Content-Security-Policy") == dev_server.CSP      # ours, not the upstream's


def test_proxy_reports_an_unreachable_api():
    def transport(method, url, headers, body):
        raise OSError("connection refused")

    response = get(dev_server.App(api_url="http://127.0.0.1:8280", transport=transport), "/v1/me")
    assert response.status == 502
    error = response.json()["error"]
    assert error["code"] == "api_unreachable" and "--mock" in error["message"]


def test_the_app_needs_nothing_the_policy_forbids():
    """No inline script or style, no event-handler attributes and no other origin in the HTML."""
    with open(os.path.join(WEB, "index.html"), "r", encoding="utf-8") as handle:
        html = handle.read()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)
    assert "<style" not in html and not re.search(r"\sstyle\s*=", html)
    assert not re.search(r"\son[a-z]+\s*=", html)
    assert not re.search(r"(src|href)\s*=\s*[\"'](https?:)?//", html)
    for source in re.findall(r"(?:src|href)=\"([^\"#]+)\"", html):
        assert dev_server.resolve_static(os.path.realpath(WEB), "/" + source), source


def test_served_code_has_no_other_origin_or_inline_style():
    """CSS and JavaScript load nothing from elsewhere and write no style attributes."""
    for folder, _dirs, files in os.walk(WEB):
        if any(part in dev_server.PRIVATE_DIRS for part in folder.split(os.sep)):
            continue
        for name in files:
            path = os.path.join(folder, name)
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
            if name.endswith(".css"):
                # Only the sign-in banner uses the shared landscape. Query
                # suggestions have their own icons and load no raster assets.
                if name == "pages.css":
                    banner = 'url("art/lake.jpg")'
                    assert text.count(banner) == 1
                    assert banner in text.split(".auth-brand::before {", 1)[1].split("}", 1)[0]
                    text = text.replace(banner, "")
                assert not re.search(r"@import|url\s*\(", text, re.IGNORECASE), path
            if name.endswith(".js"):
                assert not re.search(r"import\s*\(?\s*[\"']https?:", text), path
                assert not re.search(r"from\s+[\"']https?:", text), path
                assert "setAttribute(\"style\"" not in text and ".cssText" not in text, path


def test_main_refuses_mock_and_api_together():
    with pytest.raises(SystemExit):
        dev_server.main(["--mock", "--api", "http://127.0.0.1:8280"])
    with pytest.raises(SystemExit):
        dev_server.main(["--demo", "--mock"])


def test_json_bodies_are_utf8(app):
    assert isinstance(json.loads(get(app, "/v1/auth/status").body.decode("utf-8"))["sso"]["enabled"], bool)


# --- --demo: the real server in process ---------------------------------------------


@pytest.fixture(scope="module")
def demo():
    from mockgen import realapp
    # A fixed moment in the past: the same data on every run.
    made = dev_server.make_demo(now=realapp.TEST_NOW)
    yield dev_server.App(demo=made)
    made.close()


def send(app, method, target, body=None, cookie="", csrf=None):
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["X-CSRF-Token"] = csrf
    return dev_server.handle_request(app, method, target, headers, json.dumps(body).encode("utf-8") if body is not None else b"")


def sign_in(app, role):
    from mockgen import realapp
    reply = send(app, "POST", "/v1/auth/login", {"username": realapp.PEOPLE[role][0], "password": realapp.PASSWORD})
    assert reply.status == 200, reply.body
    cookie = "; ".join(value.split(";")[0] for key, value in reply.headers if key.lower() == "set-cookie")
    return cookie, reply.json()["csrf_token"]


def test_demo_is_the_real_server_with_the_demo_packages_data(demo):
    from mockgen import realapp
    seeded = demo.demo.seeded
    assert seeded["by"] == "trailgrep.demo", "the demo package was not used: %s" % seeded["why"]
    assert seeded["events"] >= 2000 and len(seeded["source_types"]) >= 3 and "aws:cloudtrail" in seeded["source_types"]
    assert seeded["rules"] > 0 and seeded["alerts"] > 0 and seeded["alerts"] == demo.demo.app.store.count("alerts")
    assert type(demo.demo.app).__module__.startswith("trailgrep.server")
    assert type(demo.demo.app.engine).__name__ == "FakeEngine"
    notes = "\n".join(dev_server.demo_notes(demo.demo))
    assert realapp.PASSWORD in notes and "admin@example.com" in notes and "demo-analyst" in notes and "trailgrep.demo" in notes
    # Static files and the security headers are the dev server's, as in every mode.
    page = get(demo, "/")
    assert page.status == 200 and "script-src 'self'" in page.header("Content-Security-Policy")


def test_demo_sign_in_is_real_cookies_csrf_and_permissions(demo):
    from mockgen import realapp
    assert get(demo, "/v1/me").status == 401
    status = get(demo, "/v1/auth/status").json()
    assert status["setup_required"] is False and status["password"] is True
    wrong = send(demo, "POST", "/v1/auth/login", {"username": realapp.PEOPLE["analyst"][0], "password": "not the password"})
    assert wrong.status == 401 and wrong.json()["error"]["code"] == "unauthenticated"

    cookie, csrf = sign_in(demo, "analyst")
    assert "trailgrep_session=" in cookie and "trailgrep_csrf=" in cookie
    me = get(demo, "/v1/me", headers={"Cookie": cookie}).json()
    assert [role["name"] for role in me["roles"]] == ["analyst"] and me["workspace"]["name"] == "Example Corp"
    # A write without the CSRF header is refused by the server; with it, the query runs.
    query = {"query": "_type=aws:cloudtrail eventName=ConsoleLogin", "start": "-7d", "end": "now", "limit": 5}
    refused = send(demo, "POST", "/v1/query", query, cookie)
    assert refused.status == 403 and refused.json()["error"]["code"] == "csrf_failed"
    found = send(demo, "POST", "/v1/query", query, cookie, csrf)
    assert found.status == 200 and found.json()["events"][0]["eventName"] == "ConsoleLogin"
    assert found.header("X-Request-Id") and found.header("Content-Security-Policy")
    # The permission check and its error are the server's: flat `needs`.
    denied = send(demo, "POST", "/v1/rules", {"name": "x"}, cookie, csrf)
    assert denied.status == 403 and denied.json()["error"]["code"] == "forbidden" and "rules:write" in denied.json()["error"]["needs"]
    out = send(demo, "POST", "/v1/auth/logout", {}, cookie, csrf)
    assert out.status == 200
    assert get(demo, "/v1/me", headers={"Cookie": cookie}).status == 401, "the session is gone on the server"


def test_demo_home_and_alerts_come_from_the_seeded_rules(demo):
    cookie, _csrf = sign_in(demo, "admin")
    home = get(demo, "/v1/home", headers={"Cookie": cookie}).json()
    assert home["panels"][:2] == ["needs_attention", "getting_started"] and home["reasons"] == {}
    assert home["coverage"]["rules"]["active"] > 0
    alerts = get(demo, "/v1/alerts", headers={"Cookie": cookie}).json()
    assert alerts["total"] == demo.demo.seeded["alerts"] and set(alerts) >= {"items", "next", "total"}
    assert set(alert["severity"] for alert in alerts["items"]) <= {"critical", "high", "medium", "low", "info"}
    # Every role's user can sign in, and the server decides what each may read.
    ingest_cookie, _ = sign_in(demo, "ingest")
    assert get(demo, "/v1/alerts", headers={"Cookie": ingest_cookie}).status == 403
    for role in ("detection_engineer", "reader"):
        role_cookie, _ = sign_in(demo, role)
        assert [entry["name"] for entry in get(demo, "/v1/me", headers={"Cookie": role_cookie}).json()["roles"]] == [role]
    assert get(demo, "/v1/demo", headers={"Cookie": cookie}).json()["state"] == "ready"


def test_demo_first_run_goes_through_the_real_setup():
    made = dev_server.make_demo(first_run=True)
    try:
        app = dev_server.App(demo=made)
        assert made.seeded["events"] == 0, "a first run starts with an empty workspace"
        assert get(app, "/v1/auth/status").json()["setup_required"] is True
        weak = send(app, "POST", "/v1/auth/setup", {"name": "Ada", "email": "ada@example.com", "password": "short"})
        assert weak.status == 400 and weak.json()["error"]["code"] == "weak_password"
        done = send(app, "POST", "/v1/auth/setup", {"name": "Ada", "email": "ada@example.com", "password": "a long passphrase 42", "workspace_name": "Ada Corp"})
        assert done.status == 201 and done.json()["workspace"]["name"] == "Ada Corp" and done.json()["csrf_token"]
        again = send(app, "POST", "/v1/auth/setup", {"name": "B", "email": "b@example.com", "password": "another long one 42"})
        assert again.status == 409 and again.json()["error"]["code"] == "setup_done"
        # What the setup page asks next: whether this server can load demo data.
        cookie = "; ".join(value.split(";")[0] for key, value in done.headers if key.lower() == "set-cookie")
        offer = get(app, "/v1/demo", headers={"Cookie": cookie}).json()
        assert offer["present"] is False and offer["state"] == "absent"
    finally:
        made.close()


def test_demo_falls_back_to_its_own_small_seeding():
    """What `--demo` holds when the demo package is missing or fails."""
    from mockgen import realapp
    made = realapp.build(package=False)
    try:
        seeded = made.seeded
        assert seeded["by"] == "web/mockgen/realapp.py" and seeded["why"]
        assert seeded["events"] > 2500 and seeded["source_types"] == ["aws:cloudtrail", "github:audit", "okta:system"]
        assert seeded["rules"] == 4 and seeded["alerts"] >= 3 and seeded["indexes"] == ["main"]
        analyst = made.client("analyst")
        assert analyst.must("GET", "/v1/me")["user"]["username"] == realapp.PEOPLE["analyst"][0]
        found = analyst.must("POST", "/v1/query", {"query": "eventName=CreateUser", "start": "-24h", "end": "now", "limit": 5})
        assert found["events"][0]["eventName"] == "CreateUser"
    finally:
        made.close()


def test_a_server_without_its_routes_fails_at_once_and_says_why(monkeypatch):
    """Under six suites at once the test server twice came up without its sign-in routes.
    All that was printed was `POST /v1/auth/setup answered 404: No such endpoint`, two
    minutes into the test, because three places kept the reason to themselves: `pkgutil`
    answers a folder it cannot list with no modules, the server started with no
    endpoint, and the builder tried its other seeding on a second server. Now the first
    of them speaks, at the start."""
    import errno
    from mockgen import realapp
    from trailgrep.api import routes
    folder = os.path.abspath(routes.__path__[0])
    real = os.listdir

    def refused(path="."):
        if os.path.abspath(str(path)) == folder:
            raise PermissionError(errno.EPERM, "Operation not permitted", path)
        return real(path)

    monkeypatch.setattr(os, "listdir", refused)
    started = []
    monkeypatch.setattr(realapp, "set_up", lambda demo: started.append(demo))
    for asked in ({"fallback": False}, {}, {"first_run": True}):
        with pytest.raises(routes.RoutesMissing) as caught:
            dev_server.make_demo(now=realapp.TEST_NOW, **asked)
        assert str(caught.value).endswith("cannot be read (Operation not permitted).")
    assert started == [], "no setup was tried on a server without routes"


def test_a_server_that_lacks_one_route_module_is_not_handed_out(monkeypatch):
    import importlib
    from mockgen import realapp
    real = importlib.import_module

    def load(name, package=None):
        if name == "trailgrep.api.routes.reports":
            raise ImportError("reports.py cannot be read")
        return real(name, package)

    monkeypatch.setattr(importlib, "import_module", load)
    with pytest.raises(realapp.Incomplete) as caught:
        realapp.build(first_run=True)
    assert str(caught.value) == ("The server started without the route module reports (ImportError: reports.py "
                                 "cannot be read), so its endpoints would answer 404.")


def test_a_demo_package_that_fails_is_an_error_for_the_tests_and_a_reason_for_a_demo(monkeypatch):
    from mockgen import realapp

    def failing(app, **asked):
        raise ValueError("the story has no events")

    # The web tests are written against the package's data: its own error, as raised.
    monkeypatch.setattr(realapp, "package_seed", lambda: (failing, None))
    with pytest.raises(ValueError, match="the story has no events"):
        realapp.build(now=realapp.TEST_NOW, fallback=False)
    monkeypatch.setattr(realapp, "package_seed", lambda: (None, "trailgrep.demo cannot be imported (ImportError: no)"))
    with pytest.raises(RuntimeError) as caught:
        realapp.build(now=realapp.TEST_NOW, fallback=False)
    assert str(caught.value) == "The demo data cannot be loaded: trailgrep.demo cannot be imported (ImportError: no)."

    # A demo for a person still starts, with the small seeding, and says why.
    monkeypatch.setattr(realapp, "package_seed", lambda: (failing, None))
    made = realapp.build(now=realapp.TEST_NOW)
    try:
        assert made.seeded["by"] == "web/mockgen/realapp.py"
        assert made.seeded["why"] == "trailgrep.demo.seed failed (ValueError: the story has no events)"
    finally:
        made.close()

    # When the small seeding fails as well, the error says what led to it.
    def broken(demo, now, scale, why):
        raise RuntimeError("POST /v1/rules answered 500")

    monkeypatch.setattr(realapp, "_from_here", broken)
    with pytest.raises(RuntimeError) as caught:
        realapp.build(now=realapp.TEST_NOW)
    assert str(caught.value) == ("The small seeding failed (RuntimeError: POST /v1/rules answered 500). It was used "
                                 "because: trailgrep.demo.seed failed (ValueError: the story has no events).")
