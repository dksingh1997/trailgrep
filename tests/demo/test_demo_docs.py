"""The demo data page: its queries run on the demo and its facts match the code."""

import os
import re

from trailgrep import demo
from trailgrep.demo import activity, content, logs, workspace
from trailgrep.demo import world as w
from trailgrep.query import parse

NOW = 1797775200.0
PAGE = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                    "docs", "site", "getting-started", "demo-data.md")


def _page():
    with open(PAGE, encoding="utf-8") as handle:
        return handle.read()


def _blocks(tag):
    return [block.strip() for block in re.findall(r"```%s\n(.*?)```" % tag, _page(), re.S)]


def test_front_matter_and_fence_tags():
    text = _page()
    assert text.startswith("---\ntitle: Demo data\ndescription: ")
    assert re.search(r"^order: \d+$", text, re.M)
    tags = set(re.findall(r"^```([a-z]+)$", text, re.M))
    assert tags <= {"query", "bash", "json", "text"}
    assert "<" not in re.sub(r"`[^`]*`", "", re.sub(r"```.*?```", "", text, flags=re.S))


def test_every_query_on_the_page_finds_something_in_the_demo(seeded):
    app = seeded["app"]
    queries = _blocks("query")
    assert len(queries) >= 9
    for text in queries:
        assert "\n" not in text
        parse(text)
        result = app.query(None, text, NOW - 2 * 86400, NOW, limit=50)
        assert result.records(), text


def test_the_page_names_what_the_demo_makes(seeded, served):
    text, summary = _page(), seeded["summary"]
    for source in demo.SOURCES:
        assert "`%s`" % source in text
    for name, profile, _, _ in workspace.INDEXES:
        assert "`%s`" % name in text and "`%s`" % profile in text
    for pack in workspace.PACKS:
        assert "`%s`" % pack in text
    for user in summary["users"]:
        assert "`%s`" % user in text
    for rule in summary["not_replayed"]:
        assert "`%s`" % rule in text
    assert "`%s`" % summary["sink"] in text
    assert "`%s`" % workspace.ACCOUNT_NAME in text
    for story in summary["stories"]:
        assert story["title"] in text
        named = set(re.findall(r"`([a-z0-9-]+(?:\.[a-z0-9-]+)+)`", text))
        assert named & set(story["rules"])
    # The first-seen rule of the last story is expected in a demo of two weeks only.
    rules = {rule for loaded in (summary, served["summary"])
             for story in loaded["stories"] for rule in story["rules"]}
    assert "`okta.signin-from-new-country`" in text
    for name in re.findall(r"`((?:okta|aws|github|k8s|google-workspace|onepassword|slack|"
                           r"endpoint|network|cross|correlation)\.[a-z0-9.-]+)`", text):
        assert name in rules or name in summary["not_replayed"], name


def test_the_page_names_the_accounts_dashboards_and_defaults(served):
    text, summary = _page(), served["summary"]
    assert "`%s` production and `%s` staging" % (w.ACCOUNT_PROD, w.ACCOUNT_STAGING) in text
    assert set(re.findall(r"(?<!\d)\d{12}(?!\d)", text)) == set(w.ACCOUNTS)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        assert "`%s`" % net in text
    assert len(summary["dashboards"]) == len(content.DASHBOARDS) == 10
    for title in summary["dashboards"]:
        assert title in text, title
    assert logs.DAYS == 14 and "| `days` | 14 |" in text
    assert "over the last 14 days" in text and "over the last 7 days" not in text
    lines = [block for block in _blocks("text") if block.startswith("Demo data loaded: ")]
    assert len(lines) == 1 and "\n" not in lines[0]
    shape = re.sub(r"\d+(\.\d+)?", "N", summary["line"])
    assert re.sub(r"\d+(\.\d+)?", "N", lines[0]) == shape
    for name in ("Where calls come from", "Failures by country", "Where flows come from"):
        assert '"%s"' % name in text
    # The figures the page gives for a load of 3,000 events are those of this load.
    metrics = _get(served["app"], "/v1/alerts/metrics")
    targets = metrics["totals"]["sla"]["acknowledge"]
    assert "%d were acknowledged inside their target and %d were not" % (
        targets["met"], targets["breached"]) in text
    assert "Most of those %d are" % targets["breached"] in text
    minutes = {group["key"]: int(round(group["time_to_acknowledge"]["median_seconds"] / 60.0))
               for group in metrics["groups"]}
    assert "after a median of %d minutes and high ones after %d minutes" % (
        minutes["critical"], minutes["high"]) in text
    cases = _get(served["app"], "/v1/cases/metrics")["time_to_resolve"]
    assert "a time to resolve of %d hours" % (cases["median_seconds"] // 3600) in text
    assert "resolved %d hours after" % (cases["median_seconds"] // 3600) in text
    skipped = summary["skipped_records"]["osquery:results"]
    assert "lists %d lines" % skipped in text
    for entry in summary["watchlist"]:
        assert "`%s`" % entry["value"] in text
    for path in activity.REFUSED:
        assert "`%s`" % path in text
    assert "`%s`" % activity.ELSEWHERE in text


def _get(app, path):
    from trailgrep.api.testing import call
    response = call(app, app.router, "GET", path)
    assert response.status == 200, response.json_body()
    return response.json_body()


def test_the_json_examples_are_what_the_routes_answer(tmp_path):
    import json
    from trailgrep.api import Router
    from trailgrep.api.routes import demo as demo_routes
    from trailgrep.api.testing import FakeApp, call
    app = FakeApp(data_dir=str(tmp_path), now=lambda: NOW)
    router = Router()
    demo_routes.register(router)
    examples = [json.loads(block) for block in _blocks("json")]
    absent = call(app, router, "GET", "/v1/demo").json_body()
    assert absent in examples
    removed = [example for example in examples if "removed" in example]
    assert len(removed) == 1
    kinds = set(removed[0]["removed"])
    call(app, router, "POST", "/v1/demo/seed", {"days": 1, "events": 2000, "wait": True})
    answer = call(app, router, "DELETE", "/v1/demo").json_body()
    assert set(answer["removed"]) == kinds and set(answer) == set(removed[0])
    # The example is the answer of a server that writes the built-in indexes.
    assert [entry["what"] for entry in removed[0]["left"]] == ["_detections", "_usage", "_audit"]
    for entry in removed[0]["left"]:
        assert entry["why"].endswith(workspace._BUILT_IN)
    assert removed[0]["left"][0]["count"] == removed[0]["removed"]["detections"]
    assert removed[0]["line"] == workspace._removal_line(removed[0]["removed"],
                                                         removed[0]["left"])
