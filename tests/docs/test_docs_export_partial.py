"""What the pages say about an export whose rows are made from part of the events.

`X-Trailgrep-Partial` is how a caller tells such a file from one that holds the first
rows of the whole answer: `X-Trailgrep-More` is `true` for both. The API reference of
the export route is generated from the route, so the route has to name the header, and
`docs/site/query/saved-and-jobs.md` ("Export a result") has to explain it. Each test
quotes what a page says and runs it against the real server app.
"""

import calendar
import os
import sys
import time
from typing import Any, Dict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _path in (os.path.join(ROOT, "src"), HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import test_docs_query_api as api  # noqa: E402

HEADER = "X-Trailgrep-Partial"
REFERENCE = os.path.join(ROOT, "docs", "site", "api", "reference", "query.md")
PAGE = os.path.join(ROOT, "docs", "site", "query", "saved-and-jobs.md")
ROUTE = "## POST /v1/query/export"
TEN = calendar.timegm((2026, 12, 20, 10, 0, 0))
MATCHING = 120
SCAN_LIMIT = 3
COUNT = "_index=crowd wh*:alice | stats count() as n"


def text_of(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return " ".join(handle.read().split())


def section(path: str, heading: str) -> str:
    """The text of one `##` section of a page, without its line breaks."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().split("\n")
    start = lines.index(heading)
    rest = lines[start + 1:]
    end = next((number for number, line in enumerate(rest) if line.startswith("## ")),
               len(rest))
    return " ".join(" ".join(rest[:end]).split())


def server_of(folder: str, **config: Any) -> Any:
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.create_index("crowd")
    engine.add("crowd", [{"_time": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                 time.gmtime(TEN - 10 - 10 * number)),
                          "_type": "t", "who": "alice"} for number in range(MATCHING)])
    return api.Server(folder, engine=engine, config=config)


def headers(sent: Any) -> Dict[str, str]:
    return dict((name.lower(), value) for name, value in sent.headers)


def test_the_reference_of_the_export_route_names_every_header_it_sends():
    """The generated page is the route's own description, so this holds the route to
    naming the header."""
    said = section(REFERENCE, ROUTE)
    for name in ("X-Trailgrep-More", "X-Trailgrep-Note", "X-Trailgrep-Row-Cap", HEADER):
        assert "`%s`" % name in said, "%s does not name %s" % (ROUTE, name)
    assert ("`X-Trailgrep-Partial` is `true` when the rows of the file are made from part "
            "of the events that match, because the search stopped early") in said
    assert "It is absent from a file that holds the whole answer or its first rows." in said


def test_the_page_about_exports_explains_the_header():
    said = text_of(PAGE)
    assert "| `%s` | `true` when the rows of the file are made from part of the events" \
        % HEADER in said
    assert "a table is then built from the events that were read, so a count in it is short" \
        in said


def test_docs_export_claim_a_table_built_from_part_of_the_events_says_so(tmp_path):
    """saved-and-jobs.md: "`true` when the rows of the file are made from part of the
    events that match, because the search stopped early ... Absent otherwise." """
    from trailgrep.api.routes import query as routes
    assert routes.PARTIAL_HEADER == HEADER
    short = server_of(str(tmp_path / "short"), query_max_scan=SCAN_LIMIT)
    try:
        sent = short.send("POST", "/v1/query/export", {"query": COUNT})
        assert sent.status == 200 and api.body_text(sent).split() == ["n", str(SCAN_LIMIT)]
        said = headers(sent)
        assert said.get(HEADER.lower()) == "true" and said.get("x-trailgrep-more") == "true"
    finally:
        short.close()
    whole = server_of(str(tmp_path / "whole"))
    try:
        sent = whole.send("POST", "/v1/query/export", {"query": COUNT})
        assert sent.status == 200 and api.body_text(sent).split() == ["n", str(MATCHING)]
        said = headers(sent)
        assert HEADER.lower() not in said and said.get("x-trailgrep-more") == "false"
    finally:
        whole.close()
