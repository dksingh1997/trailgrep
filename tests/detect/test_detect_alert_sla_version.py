"""`PUT /v1/alerts/sla` with the `version` the caller read.

The response targets are one setting (`alert_sla`). Two administrators who each save
the form, on the copy they read, would lose the first one's change without a word.
`GET` hands out the version of the stored setting (0: nothing is stored, the defaults
apply); a `PUT` that carries it is stored only while the setting is still at that
version.

No forced interleaving is needed: read, read, write, write.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_detect_visibility import env  # noqa: E402,F401 - the fixture

from trailgrep.store import Store  # noqa: E402

URL = "/v1/alerts/sla"
FIVE = {"value": {"high": {"acknowledge": "5m"}}}
NINE = {"value": {"high": {"acknowledge": "9m"}}}


def high(env):  # noqa: F811
    return env.ok("GET", URL)["targets"]["high"]["acknowledge"]


def stale(env, body):  # noqa: F811
    refused = env.refused("PUT", URL, body, status=409)
    assert refused["code"] == "version_conflict", refused
    return refused


def test_the_second_of_two_saves_from_the_same_read_is_refused_and_stores_nothing(env):  # noqa: F811
    assert env.ok("PUT", URL, FIVE)["version"] == 1
    mine = env.ok("GET", URL)
    hers = env.ok("GET", URL)
    assert mine["version"] == hers["version"] == 1
    saved = env.ok("PUT", URL, {"value": {"high": {"acknowledge": "7m"}},
                                "version": mine["version"]})
    assert saved["version"] == 2 and saved["targets"]["high"]["acknowledge"] == "7m"
    refused = stale(env, dict(NINE, version=hers["version"]))
    assert (refused["expected"], refused["actual"]) == (1, 2)
    assert high(env) == "7m" and env.ok("GET", URL)["version"] == 2
    # Read again, and the change goes in on top of the other one.
    again = env.ok("GET", URL)
    assert env.ok("PUT", URL, dict(NINE, version=again["version"]))["version"] == 3
    assert high(env) == "9m"


def test_nothing_stored_is_version_0_and_the_first_save_can_say_so(env):  # noqa: F811
    shown = env.ok("GET", URL)
    assert shown["version"] == 0 and shown["targets"] == shown["defaults"]
    # Two administrators open the form while the defaults apply, and both save.
    assert env.ok("PUT", URL, dict(FIVE, version=0))["version"] == 1
    refused = stale(env, dict(NINE, version=0))
    assert (refused["expected"], refused["actual"]) == (0, 1)
    assert high(env) == "5m"


def test_without_a_version_the_last_writer_wins_as_before(env):  # noqa: F811
    assert env.ok("PUT", URL, FIVE)["version"] == 1
    assert env.ok("PUT", URL, NINE)["version"] == 2
    assert high(env) == "9m"


def test_targets_that_were_reset_meanwhile_are_not_made_again_from_an_old_copy(env):  # noqa: F811
    env.ok("PUT", URL, FIVE)
    mine = env.ok("PUT", URL, FIVE)
    assert mine["version"] == 2
    env.app.store.delete("settings", "alert_sla")       # "Reset to defaults"
    stale(env, dict(NINE, version=mine["version"]))
    shown = env.ok("GET", URL)
    assert shown["version"] == 0 and shown["targets"] == shown["defaults"]


@pytest.mark.parametrize("version", ["1", 1.0, True, [1]])
def test_a_version_that_is_no_whole_number_is_refused_and_nothing_is_stored(env, version):  # noqa: F811
    env.ok("PUT", URL, FIVE)
    refused = env.refused("PUT", URL, dict(NINE, version=version), status=400)
    assert "version must be an integer" in refused["message"], refused
    assert high(env) == "5m" and env.ok("GET", URL)["version"] == 1


def test_targets_that_fail_their_check_are_refused_whatever_the_version(env):  # noqa: F811
    refused = env.refused("PUT", URL, {"value": {"high": {"acknowledge": "soon"}},
                                       "version": 7}, status=400)
    assert refused["code"] == "invalid_alert_sla" and refused["field"] == "high.acknowledge"
    assert env.ok("GET", URL)["version"] == 0


def test_a_save_by_another_server_process_in_between_is_seen(env):  # noqa: F811
    """The version is compared where the setting is written, with the write lock of the
    database held, so the processes that share a data directory are covered alike."""
    env.ok("PUT", URL, FIVE)
    mine = env.ok("GET", URL)
    other = Store(env.app.store.path, clock=env.app.store.clock)
    try:
        other.set_setting("alert_sla", {"high": {"acknowledge": "7m"}},
                          version=other.setting_version("alert_sla"))
    finally:
        other.close()
    stale(env, dict(NINE, version=mine["version"]))
    assert high(env) == "7m"
