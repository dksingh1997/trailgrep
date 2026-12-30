"""`GET /v1/cases/{id}/suggestions` looks through the alerts that fired around the case,
however many alerts were opened since, and says when it could not look through all.

docs/site/triage/cases.md: the suggestions are alerts that share an entity with the case
and fired within the window around the case's own alerts.

The suggestions used to be picked from the newest 1,000 alerts of the store, with the
time checked afterwards. A busy day later was enough: for a case whose alerts were older
than the newest 1,000 the answer was `items: []`, and nothing in it said that only a
part of the alerts had been looked through.
"""

from test_cases_routes import make, new_alert, user

from trailgrep.api.testing import call
from trailgrep.cases import manager


def _case(app, router, alerts):
    made = call(app, router, "POST", "/v1/cases",
                {"title": "Key created for deploy-bot", "alerts": alerts}).json_body()
    return made, "/v1/cases/%s/suggestions" % made["id"]


def _busy(app, count, time="2026-12-22T09:00:00.000Z"):
    with app.store.transaction():
        for number in range(count):
            new_alert(app, rule_id="net.scan", title="Scan", time=time,
                      group={"ecs.source.ip": "198.51.100.%d" % (number % 250 + 1)})


def test_suggestions_find_the_alert_of_the_same_user_after_a_busy_day():
    app, router = make()
    seed = new_alert(app, group={"ecs.user.name": "alice"})
    other = new_alert(app, title="Same user", time="2026-12-21T11:30:00.000Z",
                      group={"ecs.user.name": "alice"})
    made, url = _case(app, router, [seed.id])
    before = call(app, router, "GET", url).json_body()
    assert [item["alert"]["id"] for item in before["items"]] == [other.id]
    assert before["partial"] is False and before["note"] is None

    _busy(app, 1000)                    # the next day: 1,000 alerts about other things
    after = call(app, router, "GET", url).json_body()
    assert [item["alert"]["id"] for item in after["items"]] == [other.id], (
        "the case and the alert are the same as before; 1,000 newer alerts exist now and "
        "the answer is items=%r with the keys %r" % (after["items"], sorted(after)))
    assert after == before


def test_more_alerts_around_the_case_than_one_call_reads_is_said():
    """The alerts of the busy hour fired inside the window of the case, so they are all
    candidates. With room for 500 the answer says that it looked through a part."""
    app, router = make()
    seed = new_alert(app, group={"ecs.user.name": "alice"})
    old = new_alert(app, title="Same user, earlier", time="2026-12-21T10:30:00.000Z",
                    group={"ecs.user.name": "alice"})
    made, url = _case(app, router, [seed.id])
    _busy(app, 600, time="2026-12-21T11:45:00.000Z")
    late = new_alert(app, title="Same user, later", time="2026-12-21T11:50:00.000Z",
                     group={"ecs.user.name": "alice"})
    cases = app.service("cases")
    whole = cases.suggest_alerts(made["id"])
    assert [item["alert"]["id"] for item in whole["items"]] == [late.id, old.id]
    assert whole["partial"] is False and whole["note"] is None
    part = cases.suggest_alerts(made["id"], scan=500)
    assert [item["alert"]["id"] for item in part["items"]] == [late.id]
    assert part["partial"] is True and "500" in part["note"]
    # Exactly as many as there are to read is whole: 600 busy alerts, the two of alice
    # and the case's own.
    exact = cases.suggest_alerts(made["id"], scan=603)
    assert exact["partial"] is False and len(exact["items"]) == 2
    assert cases.suggest_alerts(made["id"], scan=602)["partial"] is True


def test_alerts_outside_the_window_do_not_count_against_what_one_call_reads():
    """The window is 2026-12-20T11:00Z to 2026-12-22T11:00Z. The store is asked for a day
    more on each side, because a time written with an offset can carry another date. The
    alerts of those two days are not in the window: 300 of them on each side used to use
    up a bound of 100 before one alert of the window was looked at, and the answer was
    `partial` with no suggestion."""
    app, router = make()
    seed = new_alert(app, group={"ecs.user.name": "alice"})        # 11:00Z
    other = new_alert(app, title="Same user", time="2026-12-21T11:30:00.000Z",
                      group={"ecs.user.name": "alice"})
    made, url = _case(app, router, [seed.id])
    _busy(app, 300, time="2026-12-19T09:00:00.000Z")     # the day before the window
    _busy(app, 50, time="2026-12-21T09:00:00.000Z")      # inside it
    _busy(app, 300, time="2026-12-23T09:00:00.000Z")     # the day after
    far = new_alert(app, title="Written far east", time="2026-12-23T00:30:00+14:00",
                    group={"ecs.user.name": "alice"})    # 2026-12-22T10:30Z, inside
    cases = app.service("cases")
    found = cases.suggest_alerts(made["id"], scan=100)
    assert [item["alert"]["id"] for item in found["items"]] == [far.id, other.id]
    assert found["partial"] is False and found["note"] is None
    # 52 alerts carry a text of the window (the 50, one of alice and the case's own) and
    # one is written another way: with room for the 52 all are read, with less it is said.
    assert cases.suggest_alerts(made["id"], scan=52)["partial"] is False
    part = cases.suggest_alerts(made["id"], scan=51)
    assert part["partial"] is True and "51" in part["note"]


def test_the_time_of_an_alert_is_read_by_the_instant_and_under_its_other_names():
    """What the store is asked for is wider than the window, and the instant decides:
    an alert whose time is written with an offset, or kept under another name, is
    suggested when it fired in the window and not when it did not."""
    app, router = make()
    seed = new_alert(app, group={"ecs.user.name": "alice"})        # 11:00Z
    made, url = _case(app, router, [seed.id])
    who = {"ecs.user.name": "alice"}
    inside = [
        new_alert(app, title="offset", time="2026-12-22T16:29:00+05:30", group=who),   # 10:59Z
        new_alert(app, title="edge", time="2026-12-22T11:00:00Z", group=who),
        new_alert(app, title="window end", time=None, window_end="2026-12-21T09:00:00Z",
                  group=who),
        new_alert(app, title="first edge", time="2026-12-20T11:00:00.000Z", group=who),
    ]
    new_alert(app, title="offset, outside", time="2026-12-22T16:31:00+05:30", group=who)
    new_alert(app, title="a second late", time="2026-12-22T11:00:01Z", group=who)
    new_alert(app, title="too early", time="2026-12-20T10:59:59.999Z", group=who)
    new_alert(app, title="another name, outside", time=None,
              window_end="2026-12-25T09:00:00Z", group=who)
    new_alert(app, title="somebody else", time="2026-12-21T11:10:00Z",
              group={"ecs.user.name": "bob"})
    _busy(app, 50)
    body = call(app, router, "GET", url + "?limit=100").json_body()
    assert sorted(item["alert"]["title"] for item in body["items"]) == sorted(
        alert.body["title"] for alert in inside)
    assert body["partial"] is False


def test_a_time_written_another_way_is_still_the_same_instant():
    """The window is 2026-12-20T11:00Z to 2026-12-22T11:00Z. A time may be written with
    a blank or a small "t" after the date and with an offset of most of a day, which puts
    another date in its text; and an alert whose `time` is no text at all keeps its time
    under another name. Each of these fired inside the window."""
    app, router = make()
    seed = new_alert(app, group={"ecs.user.name": "alice"})        # 11:00Z
    made, url = _case(app, router, [seed.id])
    who = {"ecs.user.name": "alice"}
    inside = [
        # 2026-12-20T11:30Z, written on the 19th
        new_alert(app, title="blank, far west", time="2026-12-19 23:30:00-12:00", group=who),
        # 2026-12-22T10:30Z, written on the 23rd
        new_alert(app, title="small t, far east", time="2026-12-23t00:30:00+14:00", group=who),
        new_alert(app, title="blank before", time=" 2026-12-21T12:00:00Z", group=who),
        new_alert(app, title="a number", time=1797850800, fired_at="2026-12-21T12:00:00Z",
                  group=who),
        new_alert(app, title="empty", time="", _time="2026-12-21T12:00:00Z", group=who),
        new_alert(app, title="a list", time=["2026-12-21"], last_seen="2026-12-21T12:00:00Z",
                  group=who),
        new_alert(app, title="null", time=None, first_seen="2026-12-21T12:00:00Z", group=who),
    ]
    new_alert(app, title="blank, far west, early", time="2026-12-19 22:30:00-12:00", group=who)
    new_alert(app, title="small t, far east, late", time="2026-12-23t01:30:00+14:00", group=who)
    new_alert(app, title="a number, outside", time=1797850800,
              fired_at="2026-12-25T12:00:00Z", group=who)
    new_alert(app, title="empty, outside", time="", _time="2026-12-25T12:00:00Z", group=who)
    new_alert(app, title="words", time="yesterday", fired_at="2026-12-21T12:00:00Z", group=who)
    body = call(app, router, "GET", url + "?limit=100").json_body()
    assert sorted(item["alert"]["title"] for item in body["items"]) == sorted(
        alert.body["title"] for alert in inside)
    assert body["total"] == len(inside) and body["partial"] is False


def test_an_alert_the_caller_may_not_see_takes_no_place_of_one_they_may():
    """The caller's data scope used to be applied after `limit`: the two best
    suggestions were alerts of another index, and the answer was an empty list although
    an alert they may see belongs to the case as well."""
    app, router = make()
    app.store.create("roles", {"name": "prod-triage", "indexes": ["prod"],
                               "permissions": ["cases:read", "alerts:read"]})
    who = {"ecs.user.name": "alice"}
    prod, dev = {"indexes": ["prod"]}, {"indexes": ["dev"]}
    seed = new_alert(app, group=who, provenance=prod)
    mine = new_alert(app, title="Mine", time="2026-12-21T10:00:00.000Z", group=who,
                     provenance=prod)
    for minute in (30, 40, 50):
        new_alert(app, title="Elsewhere", time="2026-12-21T11:%d:00.000Z" % minute, group=who,
                  provenance=dev)
    made, url = _case(app, router, [seed.id])
    everyone = call(app, router, "GET", url + "?limit=2").json_body()
    assert [item["alert"]["title"] for item in everyone["items"]] == ["Elsewhere", "Elsewhere"]
    assert everyone["total"] == 4
    scoped = user(app, "pat", ["prod-triage"])
    theirs = call(app, router, "GET", url + "?limit=2", principal=scoped).json_body()
    assert [item["alert"]["id"] for item in theirs["items"]] == [mine.id]
    assert theirs["total"] == 1 and theirs["partial"] is False


def test_a_case_without_entities_or_alerts_has_no_suggestions_and_is_whole():
    app, router = make()
    _busy(app, 20)
    made, url = _case(app, router, [])
    body = call(app, router, "GET", url).json_body()
    assert (body["items"], body["entities"], body["partial"], body["note"]) == ([], [], False, None)


def test_the_scan_is_a_setting_with_a_default_and_a_range(monkeypatch):
    assert manager.SUGGEST_SCAN_VARIABLE == "TRAILGREP_CASES_SUGGEST_SCAN"
    monkeypatch.delenv(manager.SUGGEST_SCAN_VARIABLE, raising=False)
    assert manager._suggest_scan() == manager.DEFAULT_SUGGEST_SCAN == 10000
    for text, expected in (("2500", 2500), (" 500 ", 500), ("99", 100), ("0", 100), ("-1", 100),
                           ("2000000", 1000000), ("lots", 10000), ("", 10000), ("1.5", 10000)):
        monkeypatch.setenv(manager.SUGGEST_SCAN_VARIABLE, text)
        assert manager._suggest_scan() == expected, text
