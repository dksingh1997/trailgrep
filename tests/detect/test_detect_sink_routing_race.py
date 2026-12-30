"""Two people change one alert destination at the same moment.

`SinkAdmin._routing` promises that a change which says nothing about where alerts go
changes nothing about it, and tests/detect/test_detect_sink_update_routing.py states the
rule: "Changing a destination must not widen what it gets by leaving something out."

`SinkAdmin.update` used to read the sink, copy the restrictions the request did not name
from that copy, and write the whole sink. A restriction saved between the read and the
write was removed by a request that never mentioned routing. What is kept is now taken
from the sink as it is stored at the moment of the write, inside the write.

In every test the second request runs from start to finish, on a thread of its own or
through a second store connection, after the first request has looked at the sink and
before it writes. Nothing is timed.
"""

import os
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_detect_routes import HOOK, _sink, env  # noqa: E402,F401 - `env` is the fixture

from trailgrep.detect.sinkadmin import ROUTING, SinkAdmin, SinkProblem  # noqa: E402
from trailgrep.detect.store import StoreDetectionStore  # noqa: E402
from trailgrep.sinks.delivery import SinkView, routing_reason  # noqa: E402
from trailgrep.store import Store  # noqa: E402

KEY = "test-key-not-real-0123456789abcdef"
LOW_NOISE = {"severity": "low", "tags": ["drill"], "rule_id": "aws-noisy"}
RESTRICTED = dict(min_severity="high", exclude_tags=["drill"], exclude_rule_ids=["aws-noisy"])


def sink(**changes):
    body = {"name": "pager", "type": "webhook", "config": {"url": "https://hooks.example.test/x"}}
    body.update(changes)
    return body


@pytest.fixture
def admin(tmp_path):
    store = Store(str(tmp_path / "meta.db"), secret_key=KEY)
    yield SinkAdmin(store, StoreDetectionStore(store))
    store.close()


def in_the_gap(store, other_request):
    """The calling thread's first look at a sink of `store` is answered with what is
    stored at that moment; before the caller goes on, `other_request` runs to its end
    on another thread. Returns what it gave."""
    outcome = {}
    first_thread = threading.current_thread()
    fired = []
    real = {"find": store.find, "exists": store.exists}

    def after(found, kind):
        if kind == "sinks" and not fired and threading.current_thread() is first_thread:
            fired.append(True)

            def run():
                try:
                    outcome["result"] = other_request()
                except Exception as err:  # noqa: BLE001 - the test looks at it
                    outcome["error"] = err

            other = threading.Thread(target=run, name="second-administrator")
            other.start()
            other.join(30)
            assert not other.is_alive(), "the second request did not finish"
        return found

    store.find = lambda kind, *args, **kwargs: after(real["find"](kind, *args, **kwargs), kind)
    store.exists = lambda kind, *args, **kwargs: after(real["exists"](kind, *args, **kwargs),
                                                       kind)
    return outcome


def routing(store, sink_id):
    body = store.find("sinks", sink_id).body
    return {key: body.get(key) for key in ROUTING if body.get(key)}


def test_a_rename_does_not_remove_a_restriction_saved_at_the_same_moment(admin):
    made = admin.create(sink(), actor="usr_admin_one")
    sink_id = made["id"]
    # The second administrator restricts the pager to high severity and takes the drill
    # and the noisy rule out of it. Their request is answered with the restrictions.
    second = in_the_gap(admin.store, lambda: admin.update(sink_id, sink(**RESTRICTED),
                                                          actor="usr_admin_two"))
    # The first administrator renames it and says nothing about routing.
    renamed = admin.update(sink_id, sink(name="pager-oncall"), actor="usr_admin_one")

    assert "error" not in second, second
    assert {key: second["result"].get(key) for key in RESTRICTED} == RESTRICTED
    assert renamed["name"] == "pager-oncall"
    # The rename is answered with the routing that is in force.
    assert {key: renamed.get(key) for key in RESTRICTED} == RESTRICTED
    kept = routing(admin.store, sink_id)
    reason = routing_reason(LOW_NOISE, SinkView(admin.store.find("sinks", sink_id).body))
    assert kept == RESTRICTED and reason is not None, (
        "a rename that said nothing about routing removed the restrictions another "
        "administrator had just saved: stored routing is %r, expected %r; a low-severity "
        "drill alert of the excluded rule is now %s" % (
            kept, RESTRICTED, "delivered" if reason is None else "refused (%s)" % reason))


def test_the_same_two_changes_one_after_the_other(admin):
    """The control: without the gap the restrictions were always kept."""
    sink_id = admin.create(sink(), actor="usr_admin_one")["id"]
    admin.update(sink_id, sink(**RESTRICTED), actor="usr_admin_two")
    renamed = admin.update(sink_id, sink(name="pager-oncall"), actor="usr_admin_one")
    assert renamed["name"] == "pager-oncall" and routing(admin.store, sink_id) == RESTRICTED


def test_a_restriction_taken_away_at_the_same_moment_is_not_put_back(admin):
    """The other direction: the rename must not bring back what was just removed."""
    sink_id = admin.create(sink(**RESTRICTED), actor="usr_admin_one")["id"]
    second = in_the_gap(admin.store, lambda: admin.update(
        sink_id, sink(min_severity=None, exclude_tags=None, exclude_rule_ids=["aws-noisy"]),
        actor="usr_admin_two"))
    admin.update(sink_id, sink(name="pager-oncall"), actor="usr_admin_one")
    assert "error" not in second, second
    assert routing(admin.store, sink_id) == {"exclude_rule_ids": ["aws-noisy"]}


def test_a_change_that_names_one_restriction_keeps_the_others_saved_in_the_gap(admin):
    sink_id = admin.create(sink(), actor="usr_admin_one")["id"]
    in_the_gap(admin.store, lambda: admin.update(sink_id, sink(**RESTRICTED),
                                                 actor="usr_admin_two"))
    admin.update(sink_id, sink(min_severity="critical"), actor="usr_admin_one")
    assert routing(admin.store, sink_id) == dict(RESTRICTED, min_severity="critical")


def test_routes_sent_whole_still_replace_the_routing(admin):
    """`routes` is the whole routing: it wins over what was saved in the gap, as it
    wins over what was saved before."""
    sink_id = admin.create(sink(), actor="usr_admin_one")["id"]
    in_the_gap(admin.store, lambda: admin.update(sink_id, sink(**RESTRICTED),
                                                 actor="usr_admin_two"))
    admin.update(sink_id, sink(routes=[{"tags": ["attack.*"]}]), actor="usr_admin_one")
    assert routing(admin.store, sink_id) == {"include_tags": ["attack.*"]}


def test_the_secret_and_the_check_are_those_of_the_sink_as_it_is_written(admin):
    """The stored secret a redacted value stands for is read inside the write as well:
    a change that keeps the secret keeps the one saved in the gap, and is checked
    against it."""
    made = admin.create(sink(config={"url": "https://hooks.example.test/x",
                                     "headers": {"Authorization": "Bearer first-0001"}}),
                        actor="usr_admin_one")
    sink_id, shown = made["id"], made["config"]
    assert shown["headers"]["Authorization"] != "Bearer first-0001"      # redacted
    in_the_gap(admin.store, lambda: admin.update(
        sink_id, sink(config={"url": "https://hooks.example.test/x",
                              "headers": {"Authorization": "Bearer second-0002"}},
                      **RESTRICTED), actor="usr_admin_two"))
    admin.update(sink_id, sink(name="pager-oncall", config=shown), actor="usr_admin_one")
    revealed = admin.store.reveal("sinks", sink_id).body
    assert revealed["name"] == "pager-oncall"
    assert revealed["config"]["headers"]["Authorization"] == "Bearer second-0002"
    assert routing(admin.store, sink_id) == RESTRICTED


def test_a_sink_deleted_in_the_gap_is_not_there(admin):
    """One step later than a change: the sink is gone by the time of the write."""
    sink_id = admin.create(sink(), actor="usr_admin_one")["id"]
    second = in_the_gap(admin.store, lambda: admin.delete(sink_id, actor="usr_admin_two"))
    assert admin.update(sink_id, sink(name="pager-oncall"), actor="usr_admin_one") is None
    assert second == {"result": True} and admin.store.find("sinks", sink_id) is None
    # And two deletions at once: one removes it, the other finds nothing.
    again = admin.create(sink(), actor="usr_admin_one")["id"]
    second = in_the_gap(admin.store, lambda: admin.delete(again, actor="usr_admin_two"))
    assert admin.delete(again, actor="usr_admin_one") is False and second == {"result": True}


def test_a_bad_change_is_refused_and_changes_nothing(admin):
    sink_id = admin.create(sink(**RESTRICTED), actor="usr_admin_one")["id"]
    with pytest.raises(SinkProblem):
        admin.update(sink_id, sink(min_severity="loud"), actor="usr_admin_one")
    with pytest.raises(SinkProblem):
        admin.update(sink_id, {"name": "pager"}, actor="usr_admin_one")      # no config
    assert admin.update("snk_none", {"name": "pager"}, actor="usr_admin_one") is None
    body = admin.store.find("sinks", sink_id)
    assert routing(admin.store, sink_id) == RESTRICTED and body.version == 1


def test_two_server_processes_on_one_data_directory(tmp_path):
    """Each process has its own store connection; the database file is what they share."""
    path = str(tmp_path / "meta.db")
    first, second = Store(path, secret_key=KEY), Store(path, secret_key=KEY)
    try:
        holder = SinkAdmin(first, StoreDetectionStore(first))
        standby = SinkAdmin(second, StoreDetectionStore(second))
        sink_id = holder.create(sink(), actor="usr_admin_one")["id"]
        other = in_the_gap(first, lambda: standby.update(sink_id, sink(**RESTRICTED),
                                                         actor="usr_admin_two"))
        renamed = holder.update(sink_id, sink(name="pager-oncall"), actor="usr_admin_one")
        assert "error" not in other, other
        assert renamed["name"] == "pager-oncall"
        assert routing(first, sink_id) == RESTRICTED == routing(second, sink_id)
    finally:
        second.close()
        first.close()


def test_through_the_api_a_rename_keeps_what_was_saved_at_the_same_moment(env):
    made = env.ok("POST", "/v1/sinks", _sink(), status=201)
    url = "/v1/sinks/" + made["id"]
    second = in_the_gap(env.app.store, lambda: env.ok("PUT", url, _sink(**RESTRICTED)))
    renamed = env.ok("PUT", url, _sink(name="secops-oncall"))
    assert "error" not in second, second
    assert renamed["name"] == "secops-oncall"
    assert renamed["routes"] == [{"severity": ["critical", "high"], "not_tags": ["drill"],
                                  "not_rule_ids": ["aws-noisy"]}]
    assert routing(env.app.store, made["id"]) == RESTRICTED
    assert HOOK not in str(renamed)
