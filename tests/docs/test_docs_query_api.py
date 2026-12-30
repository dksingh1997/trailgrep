"""Proves the API examples in `docs/site/query/`.

A page shows a request and its response as two fenced blocks tagged `http`:

    ```http
    POST /v1/query

    {"query": "eventName=ConsoleLogin | count", "start": "-24h"}
    ```

    ```http
    HTTP/1.1 200 OK

    {"columns": ["count"], "rows": [[6]], "...": "..."}
    ```

Every request block of a page is sent, in page order, to one real server app
(`trailgrep.server.App`) that holds the data set of `docs_query_data.py`. Nothing opens a
socket: requests are dispatched in process, as the built-in role `admin`. The server's
clock stands at the end of the example day, so `"start": "-24h"` is that day.

A response block is compared with what came back:

- the status code must be the same;
- each header line must be a header of the response;
- a JSON body must be equal, where `"..."` stands for any value, a key `"..."` in an
  object allows keys that are not printed, and a last list item `"..."` allows more
  items;
- any other body (a CSV export) must be equal as text.

`{job_id}`, `{id}` or `{next}` in a request path or body is replaced by the newest value
of that key in an earlier response of the page. After a query job is created, the test
waits for it to end before it sends the next request.

A page about events that arrive needs a clock that moves: `SCENES` names, for such a
page, a function that is called before each request and may move the clock and add
events. `live-tail.md` says on the page what its scene does.

Writing a new example: put `?` in the response block and run

    /usr/bin/python3 tests/docs/test_docs_query_api.py --fill

then replace what changes from run to run (ids, durations) with `"..."`.
"""

import json
import os
import re
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import docs_query_data as data  # noqa: E402
import test_docs_query_examples as pages  # noqa: E402

_REQUEST = re.compile(r"(GET|POST|PUT|PATCH|DELETE) (/\S*)\Z")
_STATUS = re.compile(r"HTTP/1\.1 (\d{3})\b.*\Z")
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")
ANY = "..."
#: Values that change from run to run; `--fill` writes them as "...".
VOLATILE = ("id", "job_id", "owner_id", "engine_ms", "total_ms")
REMEMBERED = ("id", "job_id", "next")
SHOWN_HEADERS = ("location", "content-disposition", "x-trailgrep-row-cap", "x-trailgrep-more",
                 "x-trailgrep-note")

Failure = Tuple[str, int, str]


class Clock(object):
    def __init__(self, now: float) -> None:
        self.now = float(now)

    def __call__(self) -> float:
        return self.now


class Server(object):
    """The real server app over the docs data set, and an administrator to call it as."""

    def __init__(self, folder: str, engine: Any = None,
                 config: Optional[Dict[str, Any]] = None) -> None:
        from trailgrep import server
        from trailgrep.auth import Principal
        self.clock = Clock(data.NOW)
        self.app = server.App(
            dict(config or {}, data_dir=os.path.join(folder, "data")),
            engine=engine if engine is not None else data.build_engine(),
            clock=self.clock, log=lambda line: None,
            route_modules=("query", "indexes", "saved"),
            service_modules=("trailgrep.queryapi.service",),
            auth_overrides={"password_iterations": 1000},
            env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"})
        record = self.app.auth.create_user("dana", roles=["admin"])
        self.admin = Principal("user", user_id=record.id, username="dana")

    def person(self, username: str, **role: Any) -> Any:
        """A user with a role of their own: `permissions`, `indexes` and the rest."""
        from trailgrep.auth import Principal
        body = {"name": "role-%s" % username, "permissions": ["query:run"], "indexes": ["*"]}
        body.update(role)
        self.app.store.create("roles", body)
        record = self.app.auth.create_user(username, roles=[body["name"]])
        return Principal("user", user_id=record.id, username=username)

    def send(self, method: str, url: str, body: Any = None, principal: Any = None) -> Any:
        from trailgrep.api.testing import call
        return call(self.app, self.app.router, method, url, body,
                    principal=principal or self.admin)

    def wait(self, job_id: str) -> None:
        self.app.services["queryapi"].jobs.wait(job_id, 10.0)

    def close(self) -> None:
        found = self.app.services.get("queryapi")
        if found is not None:
            found.stop()
        self.app.close()


def body_text(response: Any) -> str:
    """The body of a response as text; a streamed body is read to its end."""
    body = response.body
    if isinstance(body, (bytes, bytearray)):
        return bytes(body).decode("utf-8")
    if isinstance(body, str):
        return body
    return b"".join(chunk if isinstance(chunk, bytes) else chunk.encode("utf-8")
                    for chunk in body).decode("utf-8")


def plain(text: str) -> str:
    """A body that is not JSON as a page prints it: CSV ends its lines with CR LF."""
    return text.replace("\r\n", "\n").strip()


def as_json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


# --------------------------------------------------------------------------- reading a page


def split_message(text: str) -> Tuple[str, List[str], str]:
    """`(first line, header lines, body)` of a request or response block."""
    lines = text.split("\n")
    head = lines[0].strip() if lines else ""
    headers = []  # type: List[str]
    index = 1
    while index < len(lines) and lines[index].strip():
        headers.append(lines[index].strip())
        index += 1
    return head, headers, "\n".join(lines[index + 1:]).strip("\n")


def exchanges(path: str) -> List[Tuple[Any, Optional[Any]]]:
    """Each request block of a page with the response block that directly follows it."""
    blocks, _ = pages.scan(pages.read_lines(path))
    found = []
    for position, block in enumerate(blocks):
        if block.lang != "http" or not _REQUEST.match(split_message(block.text)[0]):
            continue
        answer = None
        if position + 1 < len(blocks) and blocks[position + 1].lang == "http" \
                and not _REQUEST.match(split_message(blocks[position + 1].text)[0]):
            answer = blocks[position + 1]
        found.append((block, answer))
    return found


# --------------------------------------------------------------------------- comparing


def _pattern(expected: str) -> Any:
    return re.compile(".*".join(re.escape(part) for part in expected.split(ANY)) + r"\Z",
                      re.DOTALL)


def differences(expected: Any, actual: Any, where: str = "body") -> List[str]:
    """What is different between a printed JSON value and the real one."""
    if expected == ANY:
        return []
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            return ["%s: printed an object, got %s" % (where, json.dumps(actual))]
        found = []  # type: List[str]
        open_ended = ANY in expected
        for key, value in expected.items():
            if key == ANY:
                continue
            if key not in actual:
                found.append("%s.%s: printed, but not in the response" % (where, key))
            else:
                found.extend(differences(value, actual[key], "%s.%s" % (where, key)))
        if not open_ended:
            for key in actual:
                if key not in expected:
                    found.append("%s.%s: in the response, but not printed (print it or add "
                                 "\"...\": \"...\")" % (where, key))
        return found
    if isinstance(expected, list):
        if not isinstance(actual, list):
            return ["%s: printed a list, got %s" % (where, json.dumps(actual))]
        items = list(expected)
        open_ended = bool(items) and items[-1] == ANY
        if open_ended:
            items = items[:-1]
        if len(actual) < len(items) or (len(actual) > len(items) and not open_ended):
            return ["%s: printed %d items, the response has %d" % (where, len(items), len(actual))]
        found = []
        for index, value in enumerate(items):
            found.extend(differences(value, actual[index], "%s[%d]" % (where, index)))
        return found
    if isinstance(expected, str) and ANY in expected and isinstance(actual, str):
        return [] if _pattern(expected).match(actual) else [
            "%s: printed %s, got %s" % (where, json.dumps(expected), json.dumps(actual))]
    if type(expected) is not type(actual) or expected != actual:
        return ["%s: printed %s, got %s" % (where, json.dumps(expected), json.dumps(actual))]
    return []


def compare(block: Any, response: Any) -> List[str]:
    head, headers, body = split_message(block.text)
    status = _STATUS.match(head)
    if status is None:
        return ["a response block starts with a line such as `HTTP/1.1 200 OK`"]
    found = []  # type: List[str]
    if int(status.group(1)) != response.status:
        found.append("printed status %s, the response is %d" % (status.group(1), response.status))
    real = dict((name.lower(), value) for name, value in response.headers)
    for line in headers:
        name, _, value = line.partition(":")
        got = real.get(name.strip().lower())
        if got is None or not _pattern(value.strip()).match(str(got)):
            found.append("printed header `%s`, the response has %r" % (line, got))
    text = body_text(response)
    expected, actual = as_json(body), as_json(text)
    if expected is not None and actual is not None:
        found.extend(differences(expected, actual))
    elif body.strip() != plain(text):
        found.append("printed body\n%s\nbut the response is\n%s" % (body.strip(), plain(text)))
    return found


# --------------------------------------------------------------------------- running a page


def login(number: int, ingested: float, user: str, address: str,
          happened: Optional[float] = None) -> Dict[str, Any]:
    """A console sign-in as ingest stores it: with `_id` and the moment it was ingested
    (epoch seconds). `happened` is the event's own time, one second earlier if not given."""
    def stamp(seconds: float) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))
    return {"_time": stamp(ingested - 1 if happened is None else happened),
            "_ingest_time": stamp(ingested), "_id": "d0c5live%08d" % number,
            "_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com", "awsRegion": "us-east-1",
            "sourceIPAddress": address, "userIdentity": {"type": "IAMUser", "userName": user}}


def tail_scene(server: Server, number: int) -> None:
    """`live-tail.md`: two sign-ins were ingested in the last minute before the first
    request. Before the second request five seconds pass and two more events arrive, the
    second of them with a time of its own that is two hours old. Before every later
    request two seconds pass and nothing arrives."""
    now = server.clock.now
    if number == 0:
        server.app.engine.add("cloudtrail", [login(1, now - 40, "alice", "198.51.100.7"),
                                             login(2, now - 20, "bob", "203.0.113.50")])
    elif number == 1:
        server.clock.now = now + 5
        server.app.engine.add("cloudtrail", [
            login(3, now + 1, "carol", "198.51.100.9"),
            login(4, now + 2, "alice", "198.51.100.7", happened=now - 7200)])
    else:
        server.clock.now = now + 2


#: page name -> a function called with the server and the number of the request (from 0)
#: before that request is sent.
SCENES = {"live-tail.md": tail_scene}


def play(path: str, folder: str) -> List[Tuple[Any, Optional[Any], Any, str]]:
    """Send every request of a page. Returns `(request block, response block, response,
    problem)`; `problem` says why a request could not be sent."""
    server = Server(folder)
    scene = SCENES.get(os.path.basename(path))
    seen = {}  # type: Dict[str, str]
    out = []
    try:
        for number, (block, answer) in enumerate(exchanges(path)):
            if scene is not None:
                scene(server, number)
            head, _, body = split_message(block.text)
            method, url = _REQUEST.match(head).groups()
            missing = [name for name in _PLACEHOLDER.findall(url) if name not in seen]
            if missing:
                out.append((block, answer, None, "no earlier response on the page has `%s`"
                            % missing[0]))
                continue
            url = _PLACEHOLDER.sub(lambda match: seen[match.group(1)], url)
            body = _PLACEHOLDER.sub(lambda match: seen.get(match.group(1), match.group(0)), body)
            payload = None
            if body.strip():
                payload = as_json(body)
                if payload is None:
                    out.append((block, answer, None, "the request body is not JSON"))
                    continue
            response = server.send(method, url, payload)
            text = body_text(response)
            response.body = text.encode("utf-8")
            parsed = as_json(text)
            if isinstance(parsed, dict):
                for name in REMEMBERED:
                    if isinstance(parsed.get(name), str):
                        seen[name] = parsed[name]
                if isinstance(parsed.get("job_id"), str) and method == "POST":
                    server.wait(parsed["job_id"])
            out.append((block, answer, response, ""))
    finally:
        server.close()
    return out


def check_page(path: str, folder: str) -> List[Failure]:
    failures = []  # type: List[Failure]
    for block, answer, response, problem in play(path, folder):
        if problem:
            failures.append((pages.rel(path), block.line, problem))
        elif answer is None:
            if response.status >= 500:
                failures.append((pages.rel(path), block.line, "the request failed with %d: %s"
                                 % (response.status, body_text(response)[:300])))
        elif answer.text.strip() == "?":
            failures.append((pages.rel(path), answer.line, "the response is still `?`; run "
                             "this file with --fill"))
        else:
            for message in compare(answer, response):
                failures.append((pages.rel(path), answer.line, message))
    return failures


def api_pages() -> List[str]:
    return [path for path in pages.page_files()
            if os.path.basename(path) not in pages.FOREIGN_PAGES and exchanges(path)]


def count_exchanges() -> Tuple[int, int]:
    """`(requests, requests with a printed response)` over the whole section."""
    found = [pair for path in api_pages() for pair in exchanges(path)]
    return len(found), len([pair for pair in found if pair[1] is not None])


# --------------------------------------------------------------------------- tests


def test_docs_query_api_examples_return_what_the_page_prints(tmp_path):
    failures = []  # type: List[Failure]
    for number, path in enumerate(api_pages()):
        failures.extend(check_page(path, str(tmp_path / ("page%d" % number))))
    assert not failures, pages.show(failures)


def test_docs_query_api_examples_exist():
    sent, compared = count_exchanges()
    assert sent >= 15 and compared >= 12, (sent, compared)


def test_docs_query_api_compare_finds_differences():
    printed = {"a": 1, "b": {"c": "job_...", "...": "..."}, "list": [1, "..."]}
    assert differences(printed, {"a": 1, "b": {"c": "job_42", "d": 2}, "list": [1, 2, 3]}) == []
    assert differences(printed, {"a": 2, "b": {"c": "x"}, "list": [], "more": 1}) == [
        "body.a: printed 1, got 2",
        'body.b.c: printed "job_...", got "x"',
        "body.list: printed 1 items, the response has 0",
        'body.more: in the response, but not printed (print it or add "...": "...")',
    ]
    assert differences({"n": 1}, {"n": True}) == ["body.n: printed 1, got true"]
    assert differences([1, 2], [1, 2, 3]) == ["body: printed 2 items, the response has 3"]


# --------------------------------------------------------------------------- error codes
# `errors.md` lists every error code of the query endpoints in a table headed
# `Code | Status | Meaning | What to do`. Each one is reproduced here.

DAY = {"start": "-24h"}


def _query(server: Any, text: str, principal: Any = None, **more: Any) -> Any:
    return server.send("POST", "/v1/query", dict(DAY, query=text, **more), principal)


def _unauthenticated(server: Any) -> Any:
    from trailgrep.api import Request
    from trailgrep.api.router import dispatch
    request = Request.build("POST", "/v1/query", json_body=dict(DAY, query="*"))
    request.principal = None
    request.access = None
    return dispatch(server.app, server.app.router, request, None)


def _version_conflict(server: Any) -> Any:
    saved = as_json(body_text(server.send("POST", "/v1/saved-queries",
                                          {"name": "mine", "query": "bob"})))
    return server.send("PUT", "/v1/saved-queries/%s" % saved["id"],
                       {"name": "mine", "query": "bob | count", "version": 7})


def _too_many_jobs(server: Any) -> Any:
    """Ten jobs that cannot finish, then one more."""
    import threading
    gate = threading.Event()
    real = server.app.query

    def held(*args: Any, **kwargs: Any) -> Any:
        gate.wait(20.0)
        return real(*args, **kwargs)

    server.app.query = held
    try:
        made = [server.send("POST", "/v1/query/jobs", dict(DAY, query="bob | count"))
                for _ in range(10)]
        assert [response.status for response in made] == [202] * 10
        return server.send("POST", "/v1/query/jobs", dict(DAY, query="bob | count"))
    finally:
        server.app.query = real
        gate.set()
        for response in made:
            server.wait(as_json(body_text(response))["job_id"])


def _job_queue_full(server: Any) -> Any:
    """Ten callers with ten jobs each that cannot finish, then one more caller."""
    import threading
    gate = threading.Event()
    real = server.app.query

    def held(*args: Any, **kwargs: Any) -> Any:
        gate.wait(20.0)
        return real(*args, **kwargs)

    server.app.query = held
    made = []  # type: List[Any]
    try:
        for number in range(10):
            person = server.person("caller%d" % number)
            made.extend(server.send("POST", "/v1/query/jobs", dict(DAY, query="bob | count"),
                                    person) for _ in range(10))
        assert [response.status for response in made] == [202] * 100
        return server.send("POST", "/v1/query/jobs", dict(DAY, query="bob | count"),
                           server.person("one-more"))
    finally:
        server.app.query = real
        gate.set()
        for response in made:
            server.wait(as_json(body_text(response))["job_id"])


def _internal_error(server: Any) -> Any:
    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("a bug")
    real, server.app.query = server.app.query, broken
    try:
        return _query(server, "bob")
    finally:
        server.app.query = real


def _engine_error(server: Any) -> Any:
    from trailgrep.engine import EngineError

    def down(*args: Any, **kwargs: Any) -> Any:
        raise EngineError("connection refused")
    engine = server.app.engine
    real, engine.search = engine.search, down
    try:
        return _query(server, "_index=cloudtrail bob")
    finally:
        engine.search = real


def _restriction_invalid(server: Any) -> Any:
    """A role whose stored filter does not parse. The store refuses to save such a role
    today, so the check is switched off while this one is saved, as if the role had been
    stored by an older version."""
    import trailgrep.auth.permissions as permissions
    real, permissions.role_problem = permissions.role_problem, lambda body: None
    try:
        rex = server.person("rex", restriction_filter="eventName=(")
    finally:
        permissions.role_problem = real
    return _query(server, "bob", rex)


def _unavailable(server: Any) -> Any:
    server.app.services["queryapi"].jobs.stop()
    return server.send("POST", "/v1/query/jobs", dict(DAY, query="bob"))


def _tail(server: Any, **body: Any) -> Any:
    return server.send("POST", "/v1/query/tail", dict({"query": "_index=cloudtrail"}, **body))


def _rate_limited(server: Any) -> Any:
    """The clock stands still, so the 31st call in a row is one too many."""
    made = [_tail(server, limit=1) for _ in range(30)]
    assert [response.status for response in made] == [200] * 30
    return _tail(server, limit=1)


REPRODUCTIONS = {
    "unsupported_query": lambda server: _tail(server, query="_index=cloudtrail | count"),
    "invalid_cursor": lambda server: _tail(server, after="not-a-cursor"),
    "rate_limited": _rate_limited,
    "invalid_query": lambda server: _query(server, "_index=cloudtrail | stat count()"),
    "invalid_request": lambda server: _query(server, "*", limit="ten"),
    "invalid_resource": lambda server: server.send("POST", "/v1/saved-queries", {
        "name": "x", "query": "bob", "visibility": "roles", "shared_with_roles": ["nosuch"]}),
    "unknown_index": lambda server: _query(server, "_index=nosuch"),
    "scope_conflict": lambda server: _query(
        server, "let n = 1; bob | count",
        server.person("mia", masked_fields=["sourceIPAddress"])),
    "unauthenticated": _unauthenticated,
    "forbidden": lambda server: _query(server, "_index=cloudtrail",
                                       server.person("pat", indexes=["okta"])),
    "masked_field": lambda server: _query(
        server, "sourceIPAddress=203.0.113.50",
        server.person("mia", masked_fields=["sourceIPAddress"])),
    "restriction_invalid": _restriction_invalid,
    "not_found": lambda server: server.send("GET", "/v1/query/jobs/job_nosuch"),
    "method_not_allowed": lambda server: server.send("GET", "/v1/query"),
    "version_conflict": _version_conflict,
    "too_many_jobs": _too_many_jobs,
    "job_queue_full": _job_queue_full,
    "internal_error": _internal_error,
    "engine_error": _engine_error,
    "unavailable": _unavailable,
}


def documented_codes(path: str) -> Dict[str, Tuple[int, int]]:
    """`{code: (status, line)}` from the table headed `Code | Status | ...`."""
    _, prose = pages.scan(pages.read_lines(path))
    found = {}  # type: Dict[str, Tuple[int, int]]
    in_table = False
    previous = ""
    for number, line in prose:
        if not line.lstrip().startswith("|"):
            in_table, previous = False, line
            continue
        if pages._TABLE_RULE.match(line.strip()):
            in_table = pages._cells(previous)[:2] == ["Code", "Status"]
            continue
        previous = line
        if in_table:
            cells = pages._cells(line)
            spans = pages._CODE_SPAN.findall(cells[0])
            if spans and cells[1].strip().isdigit():
                found[spans[0]] = (int(cells[1]), number)
    return found


def test_docs_query_every_error_code_is_real_and_documented(tmp_path):
    path = os.path.join(pages.PAGES, "errors.md")
    documented = documented_codes(path)
    failures = []  # type: List[Failure]
    for code in sorted(set(REPRODUCTIONS) - set(documented)):
        failures.append((pages.rel(path), 1, "the code `%s` is returned by the server but "
                         "is not in the table of error codes" % code))
    for code, (status, line) in sorted(documented.items()):
        if code not in REPRODUCTIONS:
            failures.append((pages.rel(path), line, "no test reproduces the code `%s`" % code))
            continue
        server = Server(str(tmp_path / code))
        try:
            response = REPRODUCTIONS[code](server)
            body = as_json(body_text(response)) or {}
        finally:
            server.close()
        got = (body.get("error") or {}).get("code")
        if got != code or response.status != status:
            failures.append((pages.rel(path), line, "the page says `%s` with status %d; the "
                             "server answered `%s` with status %d: %s"
                             % (code, status, got, response.status, body)))
    assert not failures, pages.show(failures)


def test_docs_query_a_job_that_lost_its_rows_says_job_lost(tmp_path):
    """`errors.md` and `saved-and-jobs.md`: after a restart a job is `failed`, `job_lost`."""
    server = Server(str(tmp_path / "lost"))
    try:
        made = as_json(body_text(server.send("POST", "/v1/query/jobs",
                                             dict(DAY, query="bob | count"))))
        server.wait(made["job_id"])
        jobs = server.app.services["queryapi"].jobs
        with jobs._lock:
            jobs._runs.clear()      # what a restart does: the rows are gone
        response = server.send("GET", "/v1/query/jobs/%s" % made["job_id"])
        found = as_json(body_text(response))
    finally:
        server.close()
    assert response.status == 200
    assert found["status"] == "failed" and found["error"]["code"] == "job_lost", found
    for page in ("errors.md", "saved-and-jobs.md"):
        with open(os.path.join(pages.PAGES, page), encoding="utf-8") as handle:
            assert "`job_lost`" in handle.read(), page


# --------------------------------------------------------------------------- --fill


def _masked(value: Any, key: str = "") -> Any:
    if key in ("engine_ms", "total_ms", "engine_queries") and value is not None:
        return ANY
    if key == "next" and isinstance(value, str):
        return ANY  # a cursor differs from run to run
    if key in VOLATILE and isinstance(value, str) and re.match(r"(sq|job|usr|key)_", value):
        return ANY
    if isinstance(value, dict):
        return dict((name, _masked(item, name)) for name, item in value.items())
    if isinstance(value, list):
        return [_masked(item) for item in value]
    return value


def pretty(value: Any, indent: int = 0, width: int = 92) -> str:
    """JSON on as few lines as fit the page: a value is written on one line when it
    fits, and broken up one level at a time when it does not."""
    flat = json.dumps(value, ensure_ascii=False)
    if not isinstance(value, (dict, list)) or not value or indent + len(flat) <= width:
        return flat
    pad = " " * (indent + 2)
    if isinstance(value, dict):
        parts = ["%s%s: %s" % (pad, json.dumps(key), pretty(item, indent + 2, width))
                 for key, item in value.items()]
        return "{\n%s\n%s}" % (",\n".join(parts), " " * indent)
    parts = [pad + pretty(item, indent + 2, width) for item in value]
    return "[\n%s\n%s]" % (",\n".join(parts), " " * indent)


def printed(response: Any) -> str:
    reasons = {200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
               400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
               409: "Conflict", 429: "Too Many Requests", 500: "Internal Server Error",
               502: "Bad Gateway", 503: "Service Unavailable"}
    lines = ["HTTP/1.1 %d %s" % (response.status, reasons.get(response.status, ""))]
    for name, value in response.headers:
        if name.lower() in SHOWN_HEADERS:
            lines.append("%s: %s" % (name, re.sub(r"(sq|job)_[0-9a-z]+", ANY, str(value))))
    text = body_text(response)
    parsed = as_json(text)
    if isinstance(parsed, dict):
        # The top level always gets one key on each line, so a short response reads well.
        body = "{\n%s\n}" % ",\n".join(
            "  %s: %s" % (json.dumps(key), pretty(item, 2))
            for key, item in _masked(parsed).items())
    else:
        body = pretty(_masked(parsed)) if parsed is not None else plain(text)
    return "\n".join(lines + ["", body])


def fill(path: str, folder: str) -> int:
    """Replace every response block that holds only `?` with the real response."""
    lines = pages.read_lines(path)
    changes = []
    for block, answer, response, problem in play(path, folder):
        if answer is not None and answer.text.strip() == "?" and response is not None:
            changes.append((answer, printed(response)))
    for answer, text in sorted(changes, key=lambda item: -item[0].opened):
        lines[answer.opened:answer.closed - 1] = text.split("\n")
    if changes:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
    return len(changes)


if __name__ == "__main__":
    scratch = tempfile.mkdtemp(prefix="docs-query-api-")
    if "--fill" in sys.argv[1:]:
        for position, page in enumerate(api_pages()):
            done = fill(page, os.path.join(scratch, "fill%d" % position))
            if done:
                print("%s: filled %d response blocks" % (pages.rel(page), done))
    problems = []  # type: List[Failure]
    for position, page in enumerate(api_pages()):
        problems.extend(check_page(page, os.path.join(scratch, "check%d" % position)))
    print(pages.show(problems) if problems else "every API example matches")
    sys.exit(1 if problems else 0)
