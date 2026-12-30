"""The limits of a dashboard are settings: one environment variable each, with the
number that used to be fixed as its default and a range it is held to."""

import importlib
import os
import subprocess
import sys

import pytest

from trailgrep.api.http import Request
from trailgrep.api.testing import AllowAll, FakeApp
from trailgrep.auth import Principal
from trailgrep.dashboards import model
from trailgrep.store import timestamp

runner = importlib.import_module("trailgrep.dashboards.runner")
shapes = importlib.import_module("trailgrep.dashboards.shape")

NOW = 1797854400         # 2026-12-21T12:00:00Z
#: variable, default, least, most
SETTINGS = [
    ("TRAILGREP_DASHBOARD_PANEL_EVENTS", 2000, 100, 100000),
    ("TRAILGREP_DASHBOARD_VARIABLE_OPTIONS", 500, 10, 10000),
    ("TRAILGREP_DASHBOARD_CHART_ROWS", 5000, 100, 100000),
]


def test_the_limits_are_what_they_were_when_nothing_is_set():
    assert (runner.PANEL_ROWS_VARIABLE, runner.DEFAULT_PANEL_ROWS,
            runner.PANEL_ROWS_RANGE) == (SETTINGS[0][0], 2000, (100, 100000))
    assert (runner.VARIABLE_OPTIONS_VARIABLE, runner.DEFAULT_VARIABLE_OPTIONS,
            runner.VARIABLE_OPTIONS_RANGE) == (SETTINGS[1][0], 500, (10, 10000))
    assert (shapes.MAX_ROWS_VARIABLE, shapes.DEFAULT_MAX_ROWS,
            shapes.MAX_ROWS_RANGE) == (SETTINGS[2][0], 5000, (100, 100000))


@pytest.mark.parametrize("name,default,least,most", SETTINGS)
@pytest.mark.parametrize("text,wanted", [
    (None, "default"), ("", "default"), ("many", "default"), ("2.5", "default"),
    (" 750 ", 750), ("1", "least"), ("-5", "least"), ("99999999999", "most")])
def test_a_limit_is_read_from_its_variable_and_held_to_its_range(monkeypatch, name, default,
                                                                 least, most, text, wanted):
    if text is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, text)
    expected = {"default": default, "least": least, "most": most}.get(wanted, wanted)
    assert shapes.whole_number(name, default, least, most) == expected


def test_the_modules_take_their_limits_from_the_variables_when_they_start():
    """A new process with the variables set: each module holds the number it was given,
    and a number outside the range is held to it."""
    env = dict(os.environ, TRAILGREP_DASHBOARD_PANEL_EVENTS="300",
               TRAILGREP_DASHBOARD_VARIABLE_OPTIONS="5",
               TRAILGREP_DASHBOARD_CHART_ROWS="250", PYTHONDONTWRITEBYTECODE="1")
    code = ("import importlib; r = importlib.import_module('trailgrep.dashboards.runner'); "
            "s = importlib.import_module('trailgrep.dashboards.shape'); "
            "print(r.PANEL_ROWS, r.VARIABLE_OPTIONS, s.MAX_ROWS)")
    ran = subprocess.run([sys.executable, "-B", "-c", code], env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, universal_newlines=True,
                         cwd=os.path.join(os.path.dirname(__file__), "..", "..", "src"))
    assert ran.returncode == 0, ran.stderr
    assert ran.stdout.split() == ["300", "10", "250"]


def stamp(epoch):
    return timestamp(epoch)[:19] + "Z"


def run(body):
    app = FakeApp(now=lambda: float(NOW))
    app.engine.add("main", [{"_time": stamp(NOW - 1 - n), "_id": "e%03d" % n, "_type": "t",
                             "host": "host-%03d" % n} for n in range(300)])
    request = Request.build("POST", "/v1/dashboards/x/run")
    request.principal = Principal.system()
    request.access = AllowAll(request.principal)
    return runner.Runner(app, cache_seconds=0).run(request, model.clean(dict(
        body, name="Limits", range={"start": "-1h", "end": "now"})))


def test_a_panel_reads_as_many_events_as_the_setting_says(monkeypatch):
    monkeypatch.setattr(runner, "PANEL_ROWS", 100)
    table, number = run({"panels": [
        {"query": "_type=t", "chart": "table", "options": {"rows": 5000}},
        {"query": "host=*ost* | sort host", "chart": "stat"}]})["panels"]
    assert len(table["data"]["rows"]) == 100 and table["data"]["total_rows"] == 300
    assert table["data"]["truncated"] is True and table["meta"]["more"] is True
    assert number["data"]["value"] == 300        # counted by the query, whatever was read


def test_a_variable_lists_as_many_choices_as_the_setting_says(monkeypatch):
    monkeypatch.setattr(runner, "VARIABLE_OPTIONS", 10)
    shown = run({"panels": [{"query": "host=$host | count", "chart": "stat"}], "variables": [
        {"name": "host", "type": "query",
         "query": "_type=t | stats count() by host | fields host"}]})["variables"][0]
    assert len(shown["options"]) == 10 and shown["truncated"] is True
    assert shown["total_options"] == 300


def test_a_chart_draws_as_many_rows_as_the_setting_says(monkeypatch):
    monkeypatch.setattr(shapes, "MAX_ROWS", 100)
    table, bars = run({"panels": [
        {"query": "_type=t | stats count() by host", "chart": "table", "options": {"rows": 5000}},
        {"query": "_type=t | stats count() by host", "chart": "bar", "options": {"limit": 200}},
    ]})["panels"]
    assert len(table["data"]["rows"]) == 100 and table["data"]["total_rows"] == 300
    assert table["data"]["truncated"] is True
    assert len(bars["data"]["categories"]) == 100 and bars["data"]["truncated"] is True
