"""Static files for the web app: content types, cache headers, the fallback to
`index.html`, and every way of trying to read a file outside the folder."""

import os

import pytest
from server_testlib import header

from trailgrep.server import static
from trailgrep.server.config import default_web_dir
from trailgrep.server.static import StaticFiles, is_api_path

SECRET = "TOP-SECRET-4711"


@pytest.fixture
def site(tmp_path):
    """A web folder with a secret file next to it and a few things that must stay private."""
    (tmp_path / "secret.txt").write_text(SECRET)
    root = tmp_path / "web"
    (root / "styles").mkdir(parents=True)
    (root / "mock").mkdir()
    (root / ".git").mkdir()
    (root / "index.html").write_text("<!doctype html><title>Trailgrep</title>")
    (root / "app.js").write_text("export const ready = true;")
    (root / "styles" / "site.css").write_text("body { margin: 0 }")
    (root / "logo.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    (root / "notes.py").write_text("print('%s')" % SECRET)
    (root / "mock" / "me.json").write_text('{"secret": "%s"}' % SECRET)
    (root / ".git" / "config").write_text(SECRET)
    (root / ".env").write_text("KEY=%s" % SECRET)
    return StaticFiles(str(root))


def test_files_are_served_with_their_content_type(site):
    for path, kind, text in (("/", "text/html; charset=utf-8", "<title>Trailgrep</title>"),
                             ("/index.html", "text/html; charset=utf-8", "<title>"),
                             ("/app.js", "text/javascript; charset=utf-8", "ready = true"),
                             ("/styles/site.css", "text/css; charset=utf-8", "margin"),
                             ("/logo.svg", "image/svg+xml", "<svg")):
        found = site.serve("GET", path)
        assert found.status == 200, path
        assert found.content_type == kind
        assert text in found.data().decode("utf-8")


def test_security_and_cache_headers(site):
    page = site.serve("GET", "/")
    assert header(page, "x-content-type-options") == "nosniff"
    assert header(page, "x-frame-options") == "DENY"
    policy = header(page, "content-security-policy")
    assert "default-src 'none'" in policy and "script-src 'self'" in policy
    assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
    assert header(page, "cache-control") == "no-cache"
    assert header(page, "etag").startswith('"') and header(page, "last-modified")


def test_a_matching_etag_is_304_without_a_body(site):
    etag = header(site.serve("GET", "/app.js"), "etag")
    again = site.serve("GET", "/app.js", {"If-None-Match": etag})
    assert again.status == 304 and again.data() == b"" and header(again, "etag") == etag
    weak = site.serve("GET", "/app.js", {"if-none-match": '"other", W/%s' % etag})
    assert weak.status == 304
    assert site.serve("GET", "/app.js", {"If-None-Match": '"stale"'}).status == 200


def test_paths_without_an_extension_fall_back_to_the_app(site):
    for path in ("/alerts", "/alerts/alr_1", "/settings/users/", "/search?q=a.b"):
        found = site.serve("GET", path)
        assert found.status == 200 and b"<title>Trailgrep</title>" in found.data(), path


def test_a_missing_asset_is_404_not_the_app(site):
    for path in ("/nope.js", "/styles/nope.css", "/favicon.ico"):
        missing = site.serve("GET", path)
        assert missing.status == 404 and b"<title>" not in missing.data(), path
        assert header(missing, "cache-control") == "no-store"


@pytest.mark.parametrize("path", [
    "/../secret.txt",
    "/../../secret.txt",
    "/styles/../../secret.txt",
    "/%2e%2e/secret.txt",
    "/%2E%2E/secret.txt",
    "/..%2fsecret.txt",
    "/%2e%2e%2fsecret.txt",
    "/%252e%252e/secret.txt",
    "/..\\secret.txt",
    "/styles/..%5c..%5csecret.txt",
    "/....//secret.txt",
    "//../secret.txt",
    "/app.js/../../secret.txt",
    "/secret.txt%00.js",
    "/%c0%ae%c0%ae/secret.txt",
    "/.env",
    "/.git/config",
    "/mock/me.json",
    "/notes.py",
    "/styles",
])
def test_nothing_outside_the_allowed_files_is_ever_sent(site, path):
    found = site.serve("GET", path)
    assert SECRET not in found.data().decode("utf-8", "replace"), path
    assert site.resolve(path) is None or path == "/styles"
    if found.status == 200:  # only the app shell may answer a path it does not know
        assert b"<title>Trailgrep</title>" in found.data()
    else:
        assert found.status == 404


def test_refused_paths_are_404_and_not_the_app(site):
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/.env", "/mock/me.json",
                 "/%252e%252e/secret.txt", "/..\\secret.txt"):
        assert site.serve("GET", path).status == 404, path


def test_a_link_that_leaves_the_folder_is_not_followed(site, tmp_path):
    os.symlink(str(tmp_path / "secret.txt"), os.path.join(site.root, "leak.txt"))
    os.symlink(str(tmp_path), os.path.join(site.root, "up"))
    for path in ("/leak.txt", "/up/secret.txt"):
        found = site.serve("GET", path)
        assert found.status == 404 and SECRET.encode() not in found.data()


def test_only_get_and_head(site):
    refused = site.serve("POST", "/")
    assert refused.status == 405 and header(refused, "allow") == "GET, HEAD"
    assert site.serve("DELETE", "/app.js").status == 405
    assert site.serve("HEAD", "/app.js").status == 200


def test_without_a_web_folder_the_answer_is_a_plain_404():
    missing = StaticFiles(None).serve("GET", "/")
    assert missing.status == 404 and b"The API is under /v1." in missing.data()


def test_a_folder_without_index_html_is_404(tmp_path):
    (tmp_path / "empty").mkdir()
    assert StaticFiles(str(tmp_path / "empty")).serve("GET", "/alerts").status == 404


def test_large_files_are_streamed_with_their_length(site, monkeypatch):
    monkeypatch.setattr(static, "STREAM_ABOVE", 10)
    big = site.serve("GET", "/app.js")
    assert big.streamed and header(big, "content-length") == "26"
    assert big.data() == b"export const ready = true;"


def test_which_paths_belong_to_the_api():
    for path in ("/healthz", "/readyz", "/v1", "/v1/me", "/scim/v2/Users",
                 "/services/collector/event", "/mcp", "/mcp/sse"):
        assert is_api_path(path), path
    for path in ("/", "/index.html", "/v1x", "/healthz2", "/readyz2", "/alerts", "/mcpx",
                 "/app.js"):
        assert not is_api_path(path), path


def test_the_shipped_web_folder_is_served_when_it_is_there():
    root = default_web_dir()
    if root is None:
        pytest.skip("this checkout has no web/index.html")
    files = StaticFiles(root)
    page = files.serve("GET", "/")
    assert page.status == 200 and page.content_type.startswith("text/html")
    assert files.serve("GET", "/../pyproject.toml").status == 404
    assert files.serve("GET", "/mock/anything.json").status == 404
