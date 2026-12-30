"""The API pages agree with the router.

1. The generated reference under `docs/site/api/reference/` is what
   `trailgrep.api.docgen` would write now. When a route is added, removed or changed and the
   pages are not regenerated, `test_reference_pages_are_current` fails and names the
   stale pages.
2. Every API path printed in a covered page (in prose, in a table or in a `curl` line)
   is a route the server registers, with the method the page gives.

Nothing here opens a socket: the router is built the way the server builds it and read.
"""

import os
import re
from typing import Iterator, List, Optional, Tuple

import pytest

import test_docs_site_common as common

from trailgrep.api import docgen
from trailgrep.api.router import Router

REGENERATE = "run: /usr/bin/python3 -m trailgrep.api.docgen"

# Paths a page prints on purpose although no route answers them, and where.
NOT_ROUTES = {
    "/v1/nothing": "api/errors.md shows the 404 answer for an endpoint that does not exist",
    "/v1/stats": "operations/several-machines.md names a search node's own endpoint",
}

_URL_BASE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?=/)|\$\{?[A-Z][A-Z0-9_]*\}?(?=/)")
_PATH = re.compile(
    r"(?:\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+)?"
    r"(?<![A-Za-z0-9_.{}<>$-])"
    r"(/(?:v1|services/collector|scim/v2|healthz|readyz|metrics|mcp)(?![A-Za-z0-9_-])[^\s`\"'|)\],;<>\\]*)")
_PLACEHOLDER = re.compile(r"\{[^}/]*\}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?")
_CURL_METHOD = re.compile(r"(?:-X\s*|--request\s+)([A-Z]+)")
_CURL_BODY = re.compile(
    r"(?:^|\s)(?:-d|--data(?:-binary|-raw|-urlencode)?|--json|-F|--form)(?:\s|=|@)")

Mention = Tuple[int, Optional[str], str]


@pytest.fixture(scope="module")
def router() -> Router:
    return docgen.load_router()


@pytest.fixture(scope="module")
def grouped(router):
    return docgen.collect(router)


# --------------------------------------------------------------------------- the generator


def test_reference_pages_are_current():
    found = docgen.stale()
    assert not found, "stale generated pages: %s\n%s" % (", ".join(found), REGENERATE)


def test_check_command_agrees(capsys):
    assert docgen.main(["--check"]) == 0, capsys.readouterr().out


def test_every_route_module_has_a_page(grouped):
    pages = docgen.build_pages()
    assert "api/reference/index.md" in pages
    for module in grouped:
        rel = "api/reference/%s.md" % module
        assert rel in pages
        assert os.path.isfile(common.page_path(rel)), "%s is missing. %s" % (rel, REGENERATE)
    assert len(pages) == len(grouped) + 1


def _table_rows(rel: str) -> List[Tuple[str, str, str]]:
    """`(method, path, permission cell)` of each row of the endpoint table of a page."""
    rows = []
    for line in common.read_lines(rel):
        found = re.match(r"^\| `([A-Z]+)` \| `(/[^`]*)` \| (.*?) \| ", line)
        if found:
            rows.append((found.group(1), found.group(2), found.group(3)))
    return rows


def test_pages_on_disk_list_exactly_the_routes(router, grouped):
    """Read the pages as a reader does and compare with the router: no route is missing
    from the reference and the reference names no route the server does not have."""
    registered = set((route.method, route.pattern) for route in router.routes())
    printed = set()
    for module in grouped:
        for method, path, _ in _table_rows("api/reference/%s.md" % module):
            printed.add((method, path))
    assert printed == registered, "missing: %s; extra: %s. %s" % (
        sorted(registered - printed), sorted(printed - registered), REGENERATE)
    in_index = set((method, path) for method, path, _ in _table_rows("api/reference/index.md"))
    assert in_index == registered


def test_pages_on_disk_print_the_permission_the_route_checks(grouped):
    for module, endpoints in grouped.items():
        cells = {(method, path): cell
                 for method, path, cell in _table_rows("api/reference/%s.md" % module)}
        for endpoint in endpoints:
            cell = cells[(endpoint.method, endpoint.path)]
            route = endpoint.route
            if route.permission:
                assert re.findall(r"`([^`]+)`", cell) == list(route.permission), (
                    "%s %s" % (endpoint.method, endpoint.path))
            elif route.auth:
                assert cell == "Any signed-in caller"
            else:
                assert cell in ("Public", "The receiver's own token", "A SCIM token")


def test_every_endpoint_has_a_section_a_summary_and_an_example(grouped):
    for module, endpoints in grouped.items():
        text = "\n".join(common.read_lines("api/reference/%s.md" % module))
        for endpoint in endpoints:
            name = "%s %s" % (endpoint.method, endpoint.path)
            assert "\n## %s\n" % name in text, "%s has no section" % name
            assert endpoint.summary.strip(), "%s has no summary" % name
            assert endpoint.summary.rstrip().endswith("."), "%s: %r" % (name, endpoint.summary)
            assert endpoint.summary_from in ("handler", "table", "module", "path")
            assert docgen.example_request(endpoint) in text, "%s has no example" % name
            for parameter in endpoint.route.names:
                assert "| `%s` | path |" % parameter in text


def test_examples_reach_the_route_they_stand_under(router, grouped):
    """Send each example's method and path through the router's own matching."""
    for endpoints in grouped.values():
        for endpoint in endpoints:
            mentions = list(_curl_mentions(docgen.example_request(endpoint).split("\n"), 1))
            assert len(mentions) == 1, docgen.example_request(endpoint)
            _, method, path = mentions[0]
            assert method == endpoint.method
            route, _ = router.match(method, path)
            assert (route.method, route.pattern) == (endpoint.method, endpoint.path), (
                "the example for %s %s is answered by %s %s" % (
                    endpoint.method, endpoint.path, route.method, route.pattern))


def test_a_handler_docstring_becomes_the_summary():
    router = Router()

    @router.get("/v1/widgets/{id}", permission="widgets:read")
    def read_widget(app, request):
        """Read one widget.

        The second paragraph stays out of the summary.
        """

    @router.post("/v1/widgets/{id}/polish", permission="widgets:write")
    def polish_widget(app, request):
        return {"ok": bool(request.query_bool("deep", False)), "name": request.json()["name"]}

    endpoints = [item for items in docgen.collect(router).values() for item in items]
    read, polish = endpoints
    assert read.summary == "Read one widget."
    assert read.summary_from == "handler"
    assert read.access == "`widgets:read`"
    assert polish.summary_from == "path"
    assert polish.summary.endswith(".")
    assert "widget" in polish.summary.lower()


def test_stale_reports_changed_missing_and_left_over_pages(tmp_path):
    site = str(tmp_path)
    written = docgen.write(site)
    assert "api/reference/index.md" in written
    assert docgen.stale(site) == []
    assert docgen.write(site) == []          # a second run changes nothing

    changed = os.path.join(site, "api", "reference", "health.md")
    with open(changed, "a", encoding="utf-8") as handle:
        handle.write("\nedited by hand\n")
    assert docgen.stale(site) == ["api/reference/health.md"]

    os.remove(os.path.join(site, "api", "reference", "query.md"))
    left_over = os.path.join(site, "api", "reference", "retired.md")
    with open(left_over, "w", encoding="utf-8") as handle:
        handle.write("# a page no route module stands behind\n")
    assert sorted(docgen.stale(site)) == ["api/reference/health.md", "api/reference/query.md",
                                          "api/reference/retired.md"]
    assert docgen.main(["--check", "--out", site]) == 1

    assert sorted(docgen.write(site)) == ["api/reference/health.md", "api/reference/query.md"]
    os.remove(left_over)
    assert docgen.main(["--check", "--out", site]) == 0


def test_a_new_route_makes_the_pages_stale(tmp_path):
    """The case the stale check exists for: a route is added and nobody regenerates."""
    site = str(tmp_path)
    docgen.write(site)
    router = docgen.load_router()
    sample = router.routes()[0]
    router.get("/v1/added-after-the-docs", sample.handler, permission="health:read")
    module = str(sample.handler.__module__).rsplit(".", 1)[-1]
    assert sorted(docgen.stale(site, router)) == sorted(["api/reference/index.md",
                                                         "api/reference/%s.md" % module])


# --------------------------------------------------------------------------- printed paths


def _clean(path: str) -> str:
    path = path.split("?", 1)[0].split("#", 1)[0]
    return path.rstrip(".:*") or "/"


def _text_mentions(line: str, number: int) -> Iterator[Mention]:
    for found in _PATH.finditer(_URL_BASE.sub(" ", line)):
        yield number, found.group(1), _clean(found.group(2))


def _curl_mentions(lines: List[str], first: int) -> Iterator[Mention]:
    """Paths in `curl` commands, with the method `curl` would send."""
    command = ""
    start = first
    for offset, line in enumerate(lines + [""]):
        if not command:
            start = first + offset
        command += " " + line.rstrip("\\")
        if line.rstrip().endswith("\\"):
            continue
        if "curl" in command:
            explicit = _CURL_METHOD.search(command)
            if explicit:
                method = explicit.group(1)
            elif _CURL_BODY.search(command):
                method = "POST"
            else:
                method = "GET"
            for _, _, path in _text_mentions(command, start):
                yield start, method, path
        command = ""


def mentions(rel: str) -> List[Mention]:
    """Every API path a page prints: `(line, method or None, path)`."""
    lines = common.read_lines(rel)
    blocks, prose = common.walk(lines)
    found = []
    for number, line in prose:
        found.extend(_text_mentions(line, number))
    for block in blocks:
        inside = block.text.split("\n")
        if block.lang in ("bash", "sh", "shell") and "curl" in block.text:
            found.extend(_curl_mentions(inside, block.line))
            continue
        for offset, line in enumerate(inside):
            found.extend(_text_mentions(line, block.line + offset))
    return found


def problem(router: Router, method: Optional[str], path: str) -> Optional[str]:
    """None when `path` (with `method`, when the page gives one) is a route."""
    if path in NOT_ROUTES:
        return None
    probe = _PLACEHOLDER.sub("sample", path)
    matching = [route for route in router.routes() if route.match(probe) is not None]
    if not matching:
        if path.endswith("/") and any(route.pattern.startswith(path)
                                      for route in router.routes()):
            return None  # a prefix such as `/v1/`, not an endpoint
        return "no route matches %s" % path
    if method in (None, "HEAD"):
        return None
    if not any(route.method == method for route in matching):
        return "%s is registered for %s, not for %s" % (
            path, ", ".join(sorted(set(route.method for route in matching))), method)
    return None


PAGES = common.own_pages()


@pytest.mark.parametrize("rel", PAGES)
def test_printed_paths_are_routes(rel, router):
    failures = []
    for number, method, path in mentions(rel):
        why = problem(router, method, path)
        if why:
            failures.append("docs/site/%s:%d: %s" % (rel, number, why))
    assert not failures, "\n".join(failures)


def test_the_path_check_sees_the_pages(router):
    """Guard against a pattern that quietly stops matching: the hand-written pages print
    more than two hundred paths, most with a method, some inside `curl` lines."""
    found = [item for rel in common.hand_written_pages() for item in mentions(rel)]
    assert len(found) >= 200, len(found)
    assert sum(1 for _, method, _ in found if method) >= 150
    paths = set(path for _, _, path in found)
    for expected in ("/v1/query", "/v1/rules", "/v1/alerts", "/v1/health", "/healthz",
                     "/services/collector/event", "/v1/connections"):
        assert expected in paths, expected


def test_the_path_check_catches_a_wrong_path_and_a_wrong_method(router):
    assert problem(router, None, "/v1/rules") is None
    assert problem(router, "GET", "/v1/rules/{id}") is None
    assert problem(router, "POST", "/v1/rules/docs.okta.example/promote") is None
    assert "no route matches" in problem(router, None, "/v1/rulez")
    assert "not for DELETE" in problem(router, "DELETE", "/v1/health")
    assert problem(router, None, "/v1/") is None
    lines = ["curl -X POST \\", "  \"http://127.0.0.1:8280/v1/query?stream=true\" \\",
             "  -d @body.json", "curl http://127.0.0.1:8280/healthz"]
    assert list(_curl_mentions(lines, 10)) == [(10, "POST", "/v1/query"),
                                              (13, "GET", "/healthz")]


def test_paths_listed_as_missing_are_missing(router):
    for path, why in NOT_ROUTES.items():
        assert not any(route.match(path) for route in router.routes()), (
            "%s is a route now; remove it from NOT_ROUTES (%s)" % (path, why))
