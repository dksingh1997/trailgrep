"""`GET /v1/alerts` pages by a position in the order, whatever the filter and whoever asks.

docs/site/api/paging.md: "you will not see a record twice on the lists that page by a
position in the order (alerts, cases, the audit log)", "A `next` of null means that you
have read everything" and, of a cursor, "Sent with other filters, or damaged, it is
refused".

Three paths of the list used to page by something else. With `tag` it was a count of
alerts to skip; for a caller whose role limits the data, and for the `sla` filter, it
was the id of the last alert shown, looked for in the list as it is now. An alert that
left the filter between two pages (acknowledged while the list is `status=open`) moved
the rest: alerts were never shown, or shown a second time, and the pass still ended with
`next: null`.
"""

import base64
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from detect_fixtures import T0, key_event  # noqa: E402
from test_detect_routes import KEY_RULE, Env, doc  # noqa: E402

from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.store import AlertError, DetectionStore, StoreDetectionStore  # noqa: E402
from trailgrep.store.errors import ValidationError  # noqa: E402

ACTORS = ("alice", "bob", "carol", "dave", "erin", "frank")
TAG = "attack.persistence"
HOUR = 3600


def _alerts(env, actors=ACTORS, at=700, index=None):
    env.clock.time = T0 + at
    observe = env.service.observer(index) if index else env.service.observe
    for number, actor in enumerate(actors):
        observe(key_event(at - 50 + number, actor=actor, _id="k-%s-%d" % (actor, at)))
    env.service.tick(T0 + at + 20)
    env.service.drain()
    env.clock.time = T0 + at + 30


def _env(tmp_path, index=None):
    env = Env(tmp_path)
    env.app.store.create("roles", {"name": "prod-only",
                                   "permissions": ["alerts:read", "alerts:write"],
                                   "indexes": ["prod"]})
    env.ok("POST", "/v1/rules", doc(sinks=[]), status=201)
    _alerts(env, index=index)
    return env


def _triage_pass(env, query, role=None):
    """Read the open alerts two at a time and acknowledge each page before asking for the
    next one: what a triage script, or an analyst working down the list, does."""
    seen, cursor, pages = [], None, 0
    while True:
        url = "/v1/alerts?%s&limit=2" % query + ("&cursor=" + cursor if cursor else "")
        page = env.ok("GET", url, role=role)
        pages += 1
        for item in page["items"]:
            seen.append(item["id"])
            env.ok("PATCH", "/v1/alerts/" + item["id"], {"action": "acknowledge"})
        cursor = page["next"]
        if not cursor or pages > 20:
            return seen


def _read(env, query, role=None, limit=2):
    seen, cursor, pages = [], None, 0
    while True:
        url = "/v1/alerts?%s&limit=%d" % (query, limit) + ("&cursor=" + cursor if cursor else "")
        page = env.ok("GET", url, role=role)
        seen.extend(item["id"] for item in page["items"])
        cursor, pages = page["next"], pages + 1
        if not cursor or pages > 40:
            return seen


# --------------------------------------------------------------------------- with a tag


def test_without_a_tag_a_triage_pass_reaches_every_open_alert(tmp_path):
    """For comparison: the same pass over the same alerts, filtered by status only."""
    env = _env(tmp_path)
    everything = {item["id"] for item in env.ok("GET", "/v1/alerts?status=open")["items"]}
    assert len(everything) == 6
    assert sorted(_triage_pass(env, "status=open")) == sorted(everything)
    assert env.ok("GET", "/v1/alerts?status=open")["total"] == 0


def test_with_a_tag_a_triage_pass_reaches_every_open_alert(tmp_path):
    env = _env(tmp_path)
    everything = {item["id"] for item in
                  env.ok("GET", "/v1/alerts?status=open&tag=%s" % TAG)["items"]}
    assert len(everything) == 6
    seen = _triage_pass(env, "status=open&tag=%s" % TAG)
    left = env.ok("GET", "/v1/alerts?status=open&tag=%s" % TAG)
    assert sorted(seen) == sorted(everything), (
        "the pass ended with next=null after %d of %d open alerts; %d are still open and "
        "were never on a page" % (len(seen), len(everything), left["total"]))
    assert left["total"] == 0 and left["items"] == []


def test_with_a_tag_an_alert_that_arrives_between_pages_does_not_repeat_one(tmp_path):
    env = _env(tmp_path)
    first = env.ok("GET", "/v1/alerts?tag=%s&limit=2" % TAG)
    assert len(first["items"]) == 2 and first["next"] and first["total"] == 6
    _alerts(env, actors=("grace",), at=900)            # one more alert of the same rule
    seen = [item["id"] for item in first["items"]]
    cursor = first["next"]
    while cursor:
        page = env.ok("GET", "/v1/alerts?tag=%s&limit=2&cursor=%s" % (TAG, cursor))
        seen.extend(item["id"] for item in page["items"])
        cursor = page["next"]
    assert len(seen) == len(set(seen)) == 6, "an alert was shown twice: %d items, %d different" % (
        len(seen), len(set(seen)))


def test_a_tag_is_counted_and_matched_by_the_store_as_a_whole_tag(tmp_path):
    """`total` is counted by the database over every alert, and a tag matches as a whole
    value of the list: the beginning of a tag, or a tag no alert has, matches nothing."""
    env = _env(tmp_path)
    assert env.ok("GET", "/v1/alerts?tag=%s&limit=1" % TAG)["total"] == 6
    assert env.ok("GET", "/v1/alerts?tag=attack.t1098.001&status=open")["total"] == 6
    for other in ("attack.persist", "attack", "ATTACK.PERSISTENCE", "attack.impact", "%"):
        answer = env.ok("GET", "/v1/alerts?tag=%s" % other)
        assert (answer["items"], answer["total"], answer["next"]) == ([], 0, None), other
    counted = env.service.detections.count_alerts(tag=TAG, status="open")
    assert counted == 6 and env.service.detections.count_alerts(tag="attack.impact") == 0


def test_a_cursor_of_the_tag_list_is_refused_with_another_filter(tmp_path):
    env = _env(tmp_path)
    cursor = env.ok("GET", "/v1/alerts?tag=%s&limit=2" % TAG)["next"]
    for query in ("limit=2", "tag=attack.t1098.001&limit=2", "tag=%s&status=open&limit=2" % TAG):
        assert env.call("GET", "/v1/alerts?%s&cursor=%s" % (query, cursor)).status == 400, query
    for damaged in ("o2", "garbage", cursor[:-4]):
        answer = env.call("GET", "/v1/alerts?tag=%s&limit=2&cursor=%s" % (TAG, damaged))
        assert answer.status == 400, damaged


# --------------------------------------------------------------------------- a limited scope


def test_a_scoped_caller_is_not_given_an_alert_twice_when_one_leaves_the_list(tmp_path):
    env = _env(tmp_path, index="prod")
    whole = env.ok("GET", "/v1/alerts?status=open", role="prod-only")
    assert whole["total"] == 6 and len(whole["items"]) == 6
    first = env.ok("GET", "/v1/alerts?status=open&limit=2", role="prod-only")
    assert len(first["items"]) == 2 and first["next"]
    seen = [item["id"] for item in first["items"]]
    # Somebody acknowledges the alert the page ended with; it leaves the open list.
    env.ok("PATCH", "/v1/alerts/" + seen[-1], {"action": "acknowledge"})
    cursor, pages = first["next"], 0
    while cursor and pages < 20:
        page = env.ok("GET", "/v1/alerts?status=open&limit=2&cursor=" + cursor,
                      role="prod-only")
        seen.extend(item["id"] for item in page["items"])
        cursor, pages = page["next"], pages + 1
    assert len(seen) == len(set(seen)) == 6, (
        "the pass over 6 alerts returned %d items, %d of them different: the page after "
        "the acknowledged alert began again at the first alert" % (len(seen), len(set(seen))))


def test_a_scoped_triage_pass_reaches_every_open_alert_with_and_without_a_tag(tmp_path):
    for number, query in enumerate(("status=open", "status=open&tag=%s" % TAG)):
        env = _env(tmp_path / str(number), index="prod")
        everything = {item["id"] for item in
                      env.ok("GET", "/v1/alerts?" + query, role="prod-only")["items"]}
        assert len(everything) == 6
        assert sorted(_triage_pass(env, query, role="prod-only")) == sorted(everything), query


@pytest.mark.parametrize("cursor", [
    base64.urlsafe_b64encode(b"after:alr_never_existed").decode("ascii"),
    "garbage", "o2", "%20"])
def test_a_cursor_that_no_list_gave_out_is_refused_for_a_scoped_caller(tmp_path, cursor):
    env = _env(tmp_path, index="prod")
    for role in ("prod-only", None):
        answer = env.call("GET", "/v1/alerts?limit=2&cursor=" + cursor, role=role)
        assert answer.status == 400, (
            "a cursor no list gave out was answered %d with %d alerts, as if it were the "
            "first page" % (answer.status, len(answer.json_body().get("items") or [])))
        assert answer.json_body()["error"]["field"] == "cursor"


def test_a_scoped_caller_pages_past_the_alerts_they_may_not_see(tmp_path):
    """Alerts of another index lie between the caller's own. Each page holds only their
    own, none is skipped or repeated, and `total` counts theirs."""
    env = _env(tmp_path, index="prod")
    _alerts(env, actors=("gina", "hal", "ivy"), at=900, index="dev")
    _alerts(env, actors=("jo", "kim"), at=1100, index="prod")
    _alerts(env, actors=("lee",), at=1300, index="dev")
    assert env.ok("GET", "/v1/alerts")["total"] == 12
    whole = env.ok("GET", "/v1/alerts?limit=500", role="prod-only")
    assert whole["total"] == 8 and whole["next"] is None and len(whole["items"]) == 8
    for limit in (1, 2, 3, 7, 8, 9):
        seen = _read(env, "status=open", role="prod-only", limit=limit)
        assert seen == [item["id"] for item in whole["items"]], limit
    page = env.ok("GET", "/v1/alerts?limit=8", role="prod-only")
    assert len(page["items"]) == 8 and page["total"] == 8
    # A role that reads no index of any alert: an empty list that says it is whole.
    env.app.store.create("roles", {"name": "other", "permissions": ["alerts:read"],
                                   "indexes": ["elsewhere"]})
    nothing = env.ok("GET", "/v1/alerts?limit=2", role="other")
    assert nothing == {"items": [], "next": None, "total": 0}


def test_a_scoped_cursor_is_refused_by_the_unrestricted_list_only_when_filters_differ(tmp_path):
    """One kind of cursor now: a position in the order of the alert store. A scoped
    caller's cursor names the same position for anyone who sends the same filters."""
    env = _env(tmp_path, index="prod")
    cursor = env.ok("GET", "/v1/alerts?status=open&limit=2", role="prod-only")["next"]
    same = env.ok("GET", "/v1/alerts?status=open&limit=2&cursor=" + cursor)
    scoped = env.ok("GET", "/v1/alerts?status=open&limit=2&cursor=" + cursor, role="prod-only")
    assert [item["id"] for item in same["items"]] == [item["id"] for item in scoped["items"]]
    assert env.call("GET", "/v1/alerts?limit=2&cursor=" + cursor, role="prod-only").status == 400


# --------------------------------------------------------------------------- the sla filter


def test_the_sla_filter_pages_by_position_too(tmp_path):
    """`sla=breached` is decided alert by alert, like a data scope. The six alerts are
    high: their acknowledge target (one hour) is long past a day later."""
    env = _env(tmp_path)
    env.clock.time = T0 + 86400
    whole = env.ok("GET", "/v1/alerts?sla=breached&status=open")
    assert whole["total"] == 6
    assert sorted(_triage_pass(env, "sla=breached&status=open")) == sorted(
        item["id"] for item in whole["items"])
    assert env.ok("GET", "/v1/alerts?sla=breached&status=open")["total"] == 0
    made_up = base64.urlsafe_b64encode(b"after:alr_never_existed").decode("ascii")
    assert env.call("GET", "/v1/alerts?sla=breached&cursor=" + made_up).status == 400


# --------------------------------------------------------------------------- the two stores


def _detection(number, tags=(TAG,), rule_id=KEY_RULE):
    return {"detection_id": "d-%04d" % number, "_time": iso(T0 + number), "rule_id": rule_id,
            "severity": "high", "title": "Key %d" % number, "tags": list(tags),
            "dedup_key": "k%d" % number}


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path):
    if request.param == "memory":
        return DetectionStore()
    from trailgrep.store import Store
    return StoreDetectionStore(Store(str(tmp_path / "meta.db")))


def test_both_stores_page_by_position_with_a_tag_and_with_a_test(store):
    """The contract of `list_alerts`, on the store in memory and on the metadata store:
    an alert that leaves the filter between two pages moves nothing, `keep` decides alert
    by alert and may change what is shown, and a cursor from elsewhere is refused."""
    ids = [store.add_alerted(_detection(number, (TAG,) if number % 2 else (TAG, "odd")))["id"]
           for number in range(9)]
    newest_first = list(reversed(ids))
    assert [alert["id"] for alert in store.all_alerts(tag=TAG)] == newest_first
    assert store.count_alerts(tag="odd") == 5 and store.count_alerts(tag="od") == 0
    seen, cursor = [], None
    while True:
        page, cursor = store.list_alerts(status="open", tag=TAG, limit=2, cursor=cursor)
        for alert in page:
            seen.append(alert["id"])
            store.update_alert(alert["id"], {"status": "acknowledged"}, "ana", T0 + 100)
        if cursor is None:
            break
    assert seen == newest_first
    assert store.list_alerts(status="open", tag=TAG) == ([], None)

    def odd_only(alert):
        return dict(alert, title="shown") if "odd" in alert["tags"] else None

    seen, cursor, pages = [], None, 0
    while True:
        page, cursor = store.list_alerts(limit=2, cursor=cursor, keep=odd_only)
        assert all(alert["title"] == "shown" for alert in page) and len(page) <= 2
        seen.extend(alert["id"] for alert in page)
        pages += 1
        if cursor is None:
            break
    assert seen == [ident for ident in newest_first if ids.index(ident) % 2 == 0]
    assert store.count_alerts(keep=odd_only) == 5 and store.count_alerts() == 9
    assert store.list_alerts(limit=2, keep=lambda alert: None) == ([], None)
    assert store.count_alerts(keep=lambda alert: None) == 0
    _, cursor = store.list_alerts(limit=2)
    for wrong in ("o2", "garbage", cursor + "x"):
        with pytest.raises(Exception) as caught:
            store.list_alerts(limit=2, cursor=wrong)
        assert isinstance(caught.value, (AlertError, ValidationError)), wrong


def test_both_stores_count_the_alerts_of_every_rule_over_everything(store):
    """`alert_counts`: per rule, the alerts since `start`, the newest of them, and how
    many were judged and closed. Counted over every alert, not over a page of them."""
    for number in range(40):
        store.add_alerted(_detection(number, rule_id="rule.a" if number < 30 else "rule.b"))
    alerts = store.all_alerts()
    for alert in alerts[:4]:                              # the four newest are of rule.b
        store.update_alert(alert["id"], {"status": "closed", "verdict": "false_positive"},
                           "ana", T0 + 100)
    store.update_alert(alerts[5]["id"], {"verdict": "true_positive"}, "ana", T0 + 100)
    store.update_alert(alerts[20]["id"], {"status": "closed"}, "ana", T0 + 100)
    counts = store.alert_counts()
    assert counts == {
        "rule.a": {"alerts": 30, "last_fired_at": iso(T0 + 29), "judged": 0,
                   "false_positive": 0, "closed": 1, "closed_false_positive": 0},
        "rule.b": {"alerts": 10, "last_fired_at": iso(T0 + 39), "judged": 5,
                   "false_positive": 4, "closed": 4, "closed_false_positive": 4}}
    assert store.alert_counts(start=T0 + 30) == {"rule.b": counts["rule.b"]}
    assert store.alert_counts(start=T0 + 25)["rule.a"]["alerts"] == 5
    assert store.alert_counts(start=T0 + 40) == {}


def test_two_processes_on_one_data_directory_page_the_same_list(tmp_path):
    """Two stores on one database file stand for two processes: one reads the open
    alerts with a tag page by page while the other acknowledges what was read and
    opens new alerts in between. The reader sees every alert that was there when it
    began, once, and the cursor of one process is good in the other."""
    from trailgrep.store import Store
    reader = StoreDetectionStore(Store(str(tmp_path / "meta.db")))
    writer = StoreDetectionStore(Store(str(tmp_path / "meta.db")))
    try:
        ids = [writer.add_alerted(_detection(number))["id"] for number in range(7)]
        seen, cursor, late = [], None, 100
        while True:
            page, cursor = reader.list_alerts(status="open", tag=TAG, limit=2, cursor=cursor)
            for alert in page:
                seen.append(alert["id"])
                writer.update_alert(alert["id"], {"status": "acknowledged"}, "ana", T0 + 50)
            writer.add_alerted(_detection(late))             # arrives while the pass runs
            late += 1
            if cursor is None:
                break
            # The other process goes on from the same place.
            assert writer.list_alerts(status="open", tag=TAG, limit=2, cursor=cursor)[0] == \
                reader.list_alerts(status="open", tag=TAG, limit=2, cursor=cursor)[0]
        assert seen == list(reversed(ids))
        assert reader.count_alerts(status="open", tag=TAG) == late - 100
        assert reader.alert_counts() == writer.alert_counts()
        assert reader.alert_counts()[KEY_RULE]["alerts"] == 7 + late - 100
    finally:
        reader.store.close()
        writer.store.close()
