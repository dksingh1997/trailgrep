"""Two loads with the same seed and the same clock give the same demo: the same alerts in
the same state with the same assignee and case, the dashboards and saved queries in the
same order, and the same sentence in the summary.

One load is the `served` fixture of this process. The other runs in a process of its
own with a fixed hash seed, which this process does not have, so that an order that
depended on how a set happens to iterate would show."""

import collections
import json
import os
import subprocess
import sys

import demo_repeat_lib as lib

from trailgrep.demo import activity, content

NOW = 1797775200.0          # 2026-12-20T14:00:00Z, a Sunday


def _other_load(tmp_path):
    env = dict(os.environ, PYTHONHASHSEED="20261220")
    done = subprocess.run(
        [sys.executable, lib.__file__, "--data-dir", str(tmp_path / "data"), "--seed", "1",
         "--now", repr(NOW)],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600,
        universal_newlines=True)
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    assert done.returncode == 0 and lines, (done.returncode, done.stderr[-4000:])
    return json.loads(lines[-1])


def test_two_loads_with_the_same_seed_and_clock_are_the_same(served, tmp_path):
    app, summary = served["app"], served["summary"]
    first = json.loads(json.dumps(lib.fingerprint(app, summary)))
    second = _other_load(tmp_path)
    assert sorted(first) == sorted(second)
    for part in sorted(first):
        assert first[part] == second[part], part
    # What was compared is not trivially equal: alerts in every state, some assigned,
    # some in a case, with more than one verdict.
    alerts = first["alerts"]
    assert len(alerts) == summary["alerts"]["total"] > 60
    states = collections.Counter(row[5] for row in alerts)
    assert min(states[name] for name in ("open", "acknowledged", "closed")) >= 5
    assert len({row[6] for row in alerts}) == 3             # nobody and two people
    assert len({row[7] for row in alerts} - {None}) >= 2
    assert len({row[10] for row in alerts} - {None}) == 2
    # The lists come in a fixed order, not the order of a shared timestamp and an id.
    titles = {entry["name"]: entry["title"]
              for entry in app.services["dashboards"].builtins()}
    assert first["dashboards"] == [titles[name] for name in content.DASHBOARDS]
    assert first["dashboards"] == summary["dashboards"]
    assert len(first["saved_queries"]) == summary["saved_queries"] >= 5
    assert first["saved_queries"] == [query["name"] for query in content.saved_queries(14)]


def test_the_sentence_of_the_summary_holds_no_duration(served):
    summary = served["summary"]
    assert "second" not in summary["line"] and summary["line"].endswith("dashboards.")
    assert isinstance(summary["seconds"], float) and summary["seconds"] > 0


def test_an_alert_is_put_in_order_by_what_it_is_about_not_by_its_id():
    one = {"id": "alr_zzzz", "created": 100.0, "rule_id": "b.rule", "group": {"user": "a"},
           "event_time": "2026-12-20T10:00:00Z", "time": "2026-12-20T10:01:00Z"}
    two = dict(one, id="alr_aaaa", rule_id="a.rule")
    three = dict(one, id="alr_mmmm", group={"user": "b"})
    assert activity.stable_key(one) == activity.stable_key(dict(one, id="alr_0000"))
    assert sorted([one, two, three], key=activity.stable_key) == [two, one, three]
    assert content.alert_order(one) == content.alert_order(dict(one, id="alr_0000"))
    assert sorted([three, one, two], key=content.alert_order) == [two, one, three]
