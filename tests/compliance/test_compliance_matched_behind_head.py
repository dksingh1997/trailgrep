"""`meta` of an evidence item whose query stopped at a `head`.

1,200 events match `ecs.user.name=*ser*`, which is checked row by row; `| head 5` has
its five and the read stops. An item keeps what its query said. `matched` was 5 with
`more` false, the same as for a filter that matches five events. It is None now, with
`at_least` beside it.
"""

from trailgrep.api.testing import FakeApp
from trailgrep.compliance import packs
from trailgrep.compliance.evidence import build
from test_compliance_evidence import END, NOW, START, item, request

EVENTS = 1200       # above the number of values a pattern is looked up for in the index
ROWS = 5            # what `head 5` takes
PACK = """
id: demo
title: Demo
framework: Demo framework
version: 1
summary: A pack for tests.
controls:
  - id: "1.1"
    title: Sign-ins are looked at
    description: Someone looks at the newest sign-ins.
    evidence:
      - id: newest
        title: The newest sign-ins of users
        type: query
        query: 'ecs.user.name=*ser* | head 5 | stats count() as events'
      - id: counted
        title: The newest events
        type: query
        query: '* | head 5 | stats count() as events'
      - id: sorted
        title: The first users by name
        type: query
        query: 'ecs.user.name=*ser* | sort ecs.user.name | head 5 | stats count() as events'
"""


def evidence():
    app = FakeApp(now=lambda: NOW)
    app.engine.add("main", [
        {"_time": "2026-12-20T10:%02d:%02d.000Z" % (number // 60, number % 60),
         "_type": "okta:system", "ecs": {"user": {"name": "user%04d" % number}}}
        for number in range(EVENTS)])
    return build(app, request(app), packs.load_pack_text(PACK), START, END)


def test_an_item_behind_a_head_keeps_that_nobody_counted():
    found = item(evidence(), "1.1", "newest")
    assert found["status"] == "collected" and found["rows"] == [[ROWS]]
    meta = found["meta"]
    assert meta["matched"] is None and meta["at_least"] == ROWS
    assert meta["more"] is False and meta["partial"] is False


def test_an_item_keeps_a_total_where_there_is_one():
    built = evidence()
    for name in ("counted", "sorted"):       # the index counts; a sort reads every event
        found = item(built, "1.1", name)
        assert found["status"] == "collected" and found["rows"] == [[ROWS]], name
        assert found["meta"]["matched"] == EVENTS and "at_least" not in found["meta"], name
