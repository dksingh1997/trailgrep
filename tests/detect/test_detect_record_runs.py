"""Runs of rules that something other than the detection service's tick made (the demo's
replay of a seeded period) are told to the service with `record_runs`: the rule then has
a last run instead of "not run yet", and still has it after a restart."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0  # noqa: E402
from test_detect_routes import KEY_RULE, READ_RULE, BULK_READ_RULE, Env, Transport, doc  # noqa: E402

from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.state import open_state  # noqa: E402


@pytest.fixture
def env(tmp_path):
    env = Env(tmp_path)
    env.ok("POST", "/v1/rules", doc(), status=201)
    env.ok("POST", "/v1/rules", doc(BULK_READ_RULE), status=201)
    return env


def restart(env):
    env.service.stop()
    env.service = detect_service.DetectService(env.app, transport=Transport(),
                                               sleep=lambda seconds: None, lag=0)
    env.app.services["detect"] = env.service
    return env.service


def health(env, rule_id):
    return [row for row in env.ok("GET", "/v1/rules/health")["items"]
            if row["rule_id"] == rule_id][0]


def test_a_recorded_run_is_the_last_run_of_the_rule(env):
    assert health(env, KEY_RULE)["last_run_at"] is None
    assert env.ok("GET", "/v1/rules/" + KEY_RULE)["last_run_at"] is None
    recorded = env.service.record_runs({
        KEY_RULE: {"time": T0 - 600, "mode": "stream", "detections": 3},
        READ_RULE: {"time": iso(T0 - 300), "slot": iso(T0 - 360), "mode": "scheduled",
                    "detections": 0}})
    assert recorded == 2
    row = health(env, KEY_RULE)
    assert row["last_run_at"] == iso(T0 - 600) and row["mode"] == "stream"
    assert health(env, READ_RULE)["last_run_at"] == iso(T0 - 300)
    assert env.ok("GET", "/v1/rules/" + KEY_RULE)["last_run_at"] == iso(T0 - 600)
    # The slot defaults to the time of the run.
    assert env.service.evaluator.last_run[KEY_RULE]["slot"] == iso(T0 - 600)
    assert env.service.evaluator.last_run[READ_RULE]["slot"] == iso(T0 - 360)
    assert env.service.evaluator.last_run[KEY_RULE]["detections"] == 3


def test_an_older_run_and_a_run_without_a_time_change_nothing(env):
    env.service.record_runs({KEY_RULE: {"time": T0 - 600, "mode": "stream", "detections": 3}})
    assert env.service.record_runs({
        KEY_RULE: {"time": T0 - 900, "mode": "scheduled", "detections": 9},   # older
        READ_RULE: {"mode": "stream"},                                        # no time
        "no.such.rule": None}) == 0
    assert env.service.record_runs({}) == 0 and env.service.record_runs(None) == 0
    row = health(env, KEY_RULE)
    assert row["last_run_at"] == iso(T0 - 600) and row["mode"] == "stream"
    assert health(env, READ_RULE)["last_run_at"] is None
    # A newer one replaces it.
    assert env.service.record_runs({KEY_RULE: {"time": T0 - 60, "mode": "stream"}}) == 1
    assert health(env, KEY_RULE)["last_run_at"] == iso(T0 - 60)


def test_recorded_runs_are_known_after_a_restart(env):
    assert env.service.state.persistent
    env.service.record_runs({KEY_RULE: {"time": T0 - 600, "mode": "stream", "detections": 3}})
    restart(env)
    row = health(env, KEY_RULE)
    assert row["last_run_at"] == iso(T0 - 600) and row["mode"] == "stream"
    assert health(env, READ_RULE)["last_run_at"] is None
    # The evaluator's own next evaluation replaces the recorded run.
    env.clock.time = T0 + 300
    env.service.tick(T0 + 300)
    env.service.drain()
    after = health(env, KEY_RULE)["last_run_at"]
    assert after is not None and after > iso(T0 - 600)
    restart(env)
    assert health(env, KEY_RULE)["last_run_at"] >= after


def test_the_module_function_reaches_the_service_or_the_state_file(env):
    # With a running service the call goes to it.
    assert detect_service.record_runs(env.app, {
        KEY_RULE: {"time": T0 - 600, "mode": "stream", "detections": 1}}) == 1
    assert health(env, KEY_RULE)["last_run_at"] == iso(T0 - 600)
    # Without one (a command that seeds a data folder) the runs go to the state file,
    # where the service finds them when it starts.
    env.service.stop()
    del env.app.services["detect"]
    assert detect_service.record_runs(env.app, {
        READ_RULE: {"time": iso(T0 - 120), "mode": "scheduled", "detections": 2},
        KEY_RULE: {"time": T0 - 900, "mode": "scheduled"},     # older than what is kept
        "undated": {"mode": "stream"}}) == 1
    assert detect_service.record_runs(env.app, {}) == 0
    state = open_state(env.app)
    try:
        kept = state.last_runs()
    finally:
        state.close()
    assert kept[READ_RULE]["at"] == T0 - 120 and kept[READ_RULE]["mode"] == "scheduled"
    assert kept[KEY_RULE]["at"] == T0 - 600 and kept[KEY_RULE]["mode"] == "stream"
    env.service = detect_service.DetectService(env.app, transport=Transport(),
                                               sleep=lambda seconds: None, lag=0)
    env.app.services["detect"] = env.service
    assert health(env, READ_RULE)["last_run_at"] == iso(T0 - 120)
    assert health(env, READ_RULE)["mode"] == "scheduled"
    assert health(env, KEY_RULE)["last_run_at"] == iso(T0 - 600)


def test_a_state_file_that_cannot_be_written_does_not_lose_the_run(env):
    said = []
    env.service._say = said.append

    def broken(runs):
        raise OSError("disk full")

    env.service.state.save_runs = broken
    assert env.service.record_runs({KEY_RULE: {"time": T0 - 600, "mode": "stream"}}) == 1
    assert health(env, KEY_RULE)["last_run_at"] == iso(T0 - 600)
    assert said and "were not written to the state file: OSError: disk full" in said[0]
