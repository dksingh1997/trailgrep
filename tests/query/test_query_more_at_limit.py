"""`more` is true only when more rows exist than were returned.

`_type=t | head 50` under a limit of 50 returns its 50 events: that is every row of the
query. It said `more: true` all the same, as if the limit had cut something, and a table
panel of `| head 2000` (a panel reads at most 2,000 rows) printed "More match; how many
is not known." under a table from which nothing was missing.
"""

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.dashboards.runner import PANEL_ROWS, Runner
from trailgrep.store import timestamp

NOW = 1797854400         # 2026-12-21T12:00:00Z
EVENTS = 3000


def stamp(epoch):
    return timestamp(epoch)[:19] + "Z"


def request():
    found = Request.build("POST", "/v1/dashboards/x/run")
    found.principal = Principal.system()
    found.access = AllowAll(found.principal)
    return found


_APP = []


def app():
    """3,000 events in the last hour, `n` from 0 (newest) to 2,999, `half` 0 or 1 and
    `pair` shared by two events."""
    if not _APP:
        made = FakeApp(now=lambda: float(NOW))
        made.engine.add("main", [
            {"_time": stamp(NOW - 1 - number), "_id": "e%05d" % number, "_type": "t",
             "msg": "hello world %d" % number, "n": number, "half": number % 2,
             "pair": number // 2} for number in range(EVENTS)])
        _APP.append(made)
    return _APP[0]


def ask(text, limit, **options):
    return app().query(request(), text, start=NOW - 3600, end=NOW, limit=limit,
                       source="dashboard", **options)


def run_one(query, chart, options=None):
    panel = {"query": query, "chart": chart}
    if options:
        panel["options"] = options
    body = model.clean({"name": "Head", "panels": [panel], "variables": [],
                        "range": {"start": "-1h", "end": "now"}})
    out = Runner(app(), cache_seconds=0).run(request(), body)
    assert out["errors"] == 0, out["panels"][0]["error"]
    return out["panels"][0]


def said(panel):
    data = panel["data"]
    return {"rows": len(data["rows"]), "total_rows": data.get("total_rows"),
            "truncated": data.get("truncated"), "at_least": data.get("at_least"),
            "meta.more": panel["meta"].get("more")}


def test_head_n_under_a_limit_of_n_is_the_whole_result():
    result = ask("_type=t | head 50", 50)
    assert len(result.events) == 50
    assert result.meta.get("more") is False, result.meta
    assert result.meta.get("partial") is False


@pytest.mark.parametrize("text,limit,rows,more", [
    ("_type=t | head 50", 51, 50, False),        # the head is below the limit
    ("_type=t | head 50", 50, 50, False),        # at it
    ("_type=t | head 50", 49, 49, True),         # above it: the limit cut one row
    ("_type=t | limit 50", 50, 50, False),       # `limit` is the other name of `head`
    ("_type=t | limit 50", 49, 49, True),
    ("_type=t | head 0", 50, 0, False),          # nothing asked for, nothing missing
    ("_type=t | head 5000", 3000, 3000, False),  # every event that matches is returned
    ("_type=t | head 5000", 2999, 2999, True),
    ("_type=t n<50 | head 50", 50, 50, False),   # the head, the limit and the matches agree
    ("_type=t n<50", 50, 50, False),             # no stage: exactly as many match
    ("_type=t n<50", 49, 49, True),
    ("_type=t", 50, 50, True),                   # no stage: more match
    ("_type=nothing | head 50", 50, 0, False),   # empty
])
def test_events_and_more_of_a_head(text, limit, rows, more):
    result = ask(text, limit)
    assert len(result.events) == rows
    assert result.meta.get("more") is more, result.meta


@pytest.mark.parametrize("text,limit,rows,more", [
    ("_type=t | tail 50", 50, 50, False),
    ("_type=t | tail 50", 49, 49, True),
    ("_type=t | sort n | head 50", 50, 50, False),
    ("_type=t | sort n | head 50", 49, 49, True),
    ("_type=t | sort -n | head 50", 51, 50, False),
    ("_type=t | eval x=1 | head 50", 50, 50, False),
    ("_type=t | eval x=1 | head 50", 49, 49, True),
    ("_type=t | dedup half", 2, 2, False),       # two rows, a limit of two
    ("_type=t | dedup half", 1, 1, True),
    ("_type=t n<100 | dedup pair", 50, 50, False),
    ("_type=t n<100 | dedup pair", 49, 49, True),
    ("_type=t | dedup pair | head 50", 50, 50, False),
])
def test_the_rows_after_other_stages_are_judged_the_same_way(text, limit, rows, more):
    """`tail`, `sort ... | head`, `dedup` and a limit equal to the row count: `more` is
    true exactly when the limit left rows out."""
    result = ask(text, limit)
    assert len(result.events) == rows
    assert result.meta.get("more") is more, result.meta


def test_a_satisfied_head_is_told_apart_from_the_same_count_of_an_incomplete_scan():
    """Fifty rows both times. `head 50` read its fifty events and stopped: whole. `sort n |
    head 50` needs every event and the scan limit stopped the read at 100 of 3,000: its
    fifty rows are made from part of the events, and the result says so."""
    whole = ask("_type=t | head 50", 50, max_scan=100)
    cut = ask("_type=t | sort n | head 50", 50, max_scan=100)
    assert len(whole.events) == len(cut.events) == 50
    assert (whole.meta.get("more"), whole.meta.get("partial")) == (False, False)
    assert (cut.meta.get("more"), cut.meta.get("partial")) == (True, True)
    # A scan limit equal to the head is no cut either: the fifty events were read.
    exact = ask("_type=t | head 50", 50, max_scan=50)
    assert len(exact.events) == 50
    assert (exact.meta.get("more"), exact.meta.get("partial")) == (False, False)
    # A filter the engine cannot answer alone, checked row by row: the same.
    checked = ask("_type=t m*:hello | head 50", 50, max_scan=100)
    assert len(checked.events) == 50
    assert (checked.meta.get("more"), checked.meta.get("partial")) == (False, False)


def test_a_table_that_holds_every_row_of_head_2000_does_not_say_that_more_match():
    """A panel of the newest 2,000 events holds all 2,000 rows the query returns, and
    the number of the same query agrees with it."""
    assert PANEL_ROWS == 2000
    table = run_one("_type=t | head 2000", "table", {"rows": 5000})
    number = run_one("_type=t | head 2000", "stat")["data"]
    assert number["value"] == 2000 and "at_least" not in number
    found = said(table)
    assert found["rows"] == 2000
    assert (found["truncated"], found["at_least"], found["meta.more"]) == \
        (False, None, False), found


def test_limit_2000_is_marked_the_same_way():
    found = said(run_one("_type=t | limit 2000", "table", {"rows": 5000}))
    assert found["rows"] == 2000
    assert (found["truncated"], found["at_least"]) == (False, None), found


@pytest.mark.parametrize("query,rows", [
    ("_type=t | head 1999", 1999),               # one below what a panel reads
    ("_type=t | eval x=1 | head 2000", 2000),    # the same 2,000 events, a stage before
    ("_type=t | sort n | head 2000", 2000),
    ("_type=t n<2000", 2000),                    # exactly 2,000 match, no stage
])
def test_the_same_rows_another_way_say_nothing(query, rows):
    found = said(run_one(query, "table", {"rows": 5000}))
    assert found["rows"] == rows
    assert (found["truncated"], found["at_least"], found["meta.more"]) == \
        (False, None, False), found


def test_a_table_that_is_cut_says_so():
    """`head 2500` returns 2,500 events and the panel reads 2,000: here the mark is
    right, and the number is 2,500."""
    found = said(run_one("_type=t | head 2500", "table", {"rows": 5000}))
    assert found["rows"] == 2000 and found["truncated"] is True
    assert run_one("_type=t | head 2500", "stat")["data"]["value"] == 2500
