"""What the pages say about an export being whole, run against the real server app.

`docs/site/query/saved-and-jobs.md` ("Export a result") and the migration article that
relies on it, `docs/site/siem/siem-migration-reconciliation.md`. Each test quotes the
sentences it proves and fails when a page no longer holds them.
"""

import calendar
import os
import sys
import time
from typing import Any, Dict, List

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for _path in (os.path.join(ROOT, "src"), HERE):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import test_docs_query_api as api  # noqa: E402

PAGE = os.path.join(ROOT, "docs", "site", "query", "saved-and-jobs.md")
ARTICLE = os.path.join(ROOT, "docs", "site", "siem", "siem-migration-reconciliation.md")
TEN = calendar.timegm((2026, 12, 20, 10, 0, 0))


def says(path: str, sentence: str) -> bool:
    """True when the page holds the sentence, however its lines are broken."""
    with open(path, encoding="utf-8") as handle:
        return sentence in " ".join(handle.read().split())


def stamp(second: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(second))


def engine_with(events: List[Dict[str, Any]]) -> Any:
    from trailgrep.engine.fake import FakeEngine
    engine = FakeEngine()
    engine.create_index("crowd")
    engine.add("crowd", events)
    return engine


def export(server: Any, **body: Any) -> Any:
    return server.send("POST", "/v1/query/export", dict(body, format="jsonl", fields=["key"]))


def more(sent: Any) -> Any:
    return dict((name.lower(), value) for name, value in sent.headers).get("x-trailgrep-more")


def test_docs_export_claim_events_that_share_a_second_are_all_read(tmp_path):
    """saved-and-jobs.md: "Events that share one second are all read, however many there
    are." The article: "`false` means the file holds every matching event, however many
    share one timestamp." """
    assert says(PAGE, "Events that share one second are all read, however many there are.")
    assert says(ARTICLE, "`false` means the file holds every matching event, however many "
                         "share one timestamp.")
    crowd = [{"_time": stamp(TEN - 3600), "_type": "t", "key": "c-%03d" % number}
             for number in range(75)]
    others = [{"_time": stamp(TEN - 60 * number), "_type": "t", "key": "o-%03d" % number}
              for number in range(1, 11)]
    server = api.Server(str(tmp_path), engine=engine_with(crowd + others),
                        config={"query_max_limit": 20})   # one query returns 20 events
    try:
        sent = export(server, query="_index=crowd")
        assert sent.status == 200 and more(sent) == "false"
        lines = api.body_text(sent).splitlines()
        assert len(lines) == 85 and len(set(lines)) == 85   # none lost, none twice
    finally:
        server.close()


def test_docs_export_claim_a_download_that_breaks_off_is_not_the_file(tmp_path):
    """saved-and-jobs.md: "When a later page cannot be read in full and the headers did
    not say that the query stopped early, the server ends the transfer without finishing
    it." Its first cause: "A page stopped at the scan limit. Send a larger `max_scan`",
    because "`max_scan` is the scan limit of each page and not of the file". The article:
    "Check that the download finished before you use the file." """
    from trailgrep.queryapi import export as exporter
    assert says(PAGE, "the server ends the transfer without finishing it.")
    assert says(PAGE, "A page stopped at the scan limit. Send a larger `max_scan`")
    assert says(PAGE, "`max_scan` is the scan limit of each page and not of the file.")
    assert says(ARTICLE, "Check that the download finished before you use the file.")
    # Thirty matching events, two hundred that the engine finds and the row check drops
    # (the name is in another field), then five more that match.
    newest = [{"_time": stamp(TEN - 10 - 10 * number), "key": "new-%02d" % number,
               "who": "alice"} for number in range(30)]
    between = [{"_time": stamp(TEN - 400 - 10 * number), "key": "mid-%03d" % number,
                "who": "bob", "seen": "alice"} for number in range(200)]
    oldest = [{"_time": stamp(TEN - 3000 - 10 * number), "key": "old-%02d" % number,
               "who": "alice"} for number in range(5)]
    server = api.Server(str(tmp_path), engine=engine_with(newest + between + oldest),
                        config={"query_max_limit": 10})
    try:
        cut = export(server, query="_index=crowd wh*:alice", max_scan=40)
        assert cut.status == 200 and more(cut) == "unknown"   # the headers promise no cut
        with pytest.raises(exporter.Cut) as stopped:
            api.body_text(cut)                                # so the body breaks off
        assert "after 30 rows" in str(stopped.value)
        whole = export(server, query="_index=crowd wh*:alice", max_scan=1000)
        assert len(api.body_text(whole).splitlines()) == 35
    finally:
        server.close()
