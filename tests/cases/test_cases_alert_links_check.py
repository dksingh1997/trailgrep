"""What an earlier release left: an alert and the cases that disagree about its case.

An alert's `case_id` and a case's list of alerts are one fact. An earlier release wrote
a change of `case_id` on an alert (`PATCH /v1/alerts/{id}`) on the alert alone, so a
database it worked on holds alerts that name a case which does not list them, cases
that list an alert which names no case or another one, and alerts that two cases
list. After a start the cases service walks through the cases and the alerts that name
a case, a few pages at each tick, and puts every such alert in one case.

Each test writes an alert the way that release did (`old_patch`: the alert alone), lets
the scheduler's tick of the cases service run until it says that it is done, and reads
the result through the routes. Nothing is timed.
"""

import calendar
import threading

import pytest

from trailgrep.api.testing import call
from trailgrep.cases import CaseManager
from trailgrep.cases import manager as manager_module
from trailgrep.cases import service as cases_service
from trailgrep.engine.fake import FakeEngine
from trailgrep.server.app import App
from trailgrep.store import Store
from trailgrep.store.errors import BusyError

START = calendar.timegm((2026, 12, 24, 10, 0, 0))
WAIT = 30              # seconds until a stuck test gives up; a good run waits for none


class World(object):
    """The server on a data directory, a clock the test moves, and what it logged."""

    def __init__(self, tmp_path):
        self.now, self.logs = START, []
        self.app = App({"data_dir": str(tmp_path / "data")}, engine=FakeEngine(),
                       clock=lambda: self.now, env={}, log=self.logs.append)
        for name in ("detect", "cases"):
            if name not in self.app.services:
                self.app.close()
                pytest.skip("the app runs without the %s service here" % name)
        self.cases = self.app.services["cases"]
        self.store = self.app.store
        self.made = 0

    def later(self, seconds=60):
        self.now += seconds

    def alert(self):
        """An open alert, made the way the detect service makes one."""
        self.made += 1
        return self.app.services["detect"].detections.add_alerted({
            "detection_id": "d_%04d" % self.made, "rule_id": "r1", "rule_name": "Key created",
            "severity": "high", "title": "Access key created for user %d" % self.made,
            "_time": "2026-12-24T09:00:00.000Z", "group": {"user": "u%d" % self.made},
            "dedup_key": "k%d" % self.made, "count": 1})["id"]

    def case(self, title, **more):
        made = call(self.app, self.app.router, "POST", "/v1/cases", dict({"title": title},
                                                                        **more))
        assert made.status == 201, made.json_body()
        return made.json_body()["id"]

    def old_patch(self, alert_id, case_id):
        """`PATCH /v1/alerts/{id}` with `case_id` as an earlier release carried it out:
        on the alert, and nothing on any case."""
        self.app.services["detect"].detections.update_alert(alert_id, {"case_id": case_id},
                                                            "usr_ana", self.now)

    def old_link(self, alert_id, case_id):
        """A link as an earlier release made it, also to a case that had been merged
        away: the case lists the alert and the alert names the case."""
        def add(body):
            body["alerts"] = list(body.get("alerts") or []) + [alert_id]
            body["activity"].append({"id": "act_%d" % len(body["activity"]),
                                     "time": "2026-12-24T10:00:30.000000Z",
                                     "kind": "alert_linked", "actor": "ana",
                                     "detail": {"alert_id": alert_id}})

        with self.store.transaction():
            self.store.mutate("cases", case_id, add, actor="usr_ana")
            self.old_patch(alert_id, case_id)

    def merge(self, target, source):
        merged = call(self.app, self.app.router, "POST", "/v1/cases/%s/merge" % target,
                      {"source": source})
        assert merged.status == 200, merged.json_body()

    def check(self):
        """The ticks the scheduler gives the cases service after a start, until the
        check says that it has been through everything. Returns its last answer; None
        from a build whose cases service has no tick."""
        tick = getattr(self.cases, "tick", None)
        if not callable(tick):
            return None
        for _ in range(200):
            answer = tick(self.now)
            if answer["done"]:
                return answer
        raise AssertionError("the check did not come to an end: %r" % (answer,))

    def page(self, case_id):
        got = call(self.app, self.app.router, "GET", "/v1/cases/%s" % case_id)
        assert got.status == 200, got.json_body()
        return got.json_body()

    def listed(self, case_id):
        return self.page(case_id)["alert_ids"]

    def named(self, alert_id):
        got = call(self.app, self.app.router, "GET", "/v1/alerts/%s" % alert_id)
        assert got.status == 200, got.json_body()
        return got.json_body()["case_id"]

    def cases_of(self, alert_id):
        """The cases that list this alert, as `GET /v1/cases?alert_id=` finds them."""
        got = call(self.app, self.app.router, "GET", "/v1/cases?alert_id=%s" % alert_id)
        assert got.status == 200, got.json_body()
        return sorted(item["id"] for item in got.json_body()["items"])

    def last(self, case_id):
        """The last entry of the case's activity: (kind, actor, detail)."""
        entry = self.store.get("cases", case_id).body["activity"][-1]
        return entry["kind"], entry["actor"], entry["detail"]

    def versions(self):
        return {(kind, record.id): record.version for kind in ("cases", "alerts")
                for record in self.store.list_all(kind)}

    def said(self):
        return [line for line in self.logs if line.startswith("cases:")]


@pytest.fixture
def world(tmp_path):
    made = World(tmp_path)
    yield made
    made.app.close()


def test_the_scheduler_gives_the_cases_service_its_ticks(world):
    assert cases_service.TICK_SECONDS > 0
    job = world.app.scheduler.job("cases")
    assert job.seconds == cases_service.TICK_SECONDS
    alert, case = world.alert(), world.case("Keys of deploy-bot")
    world.old_patch(alert, case)
    assert job.run(world.now) == {"done": True, "cases": 1, "alerts": 1, "settled": 1,
                                  "failed": 0}
    assert world.listed(case) == [alert]


def test_an_alert_that_names_a_case_which_does_not_list_it_is_listed_there(world):
    """The change of `case_id` asked for a link, and the link is what it gets."""
    alert, case = world.alert(), world.case("Keys of deploy-bot")
    world.old_patch(alert, case)
    assert world.listed(case) == [] and world.named(alert) == case     # as it was left
    audited = len(world.store.drain_audit())
    world.later()
    world.check()
    assert world.listed(case) == [alert] and world.page(case)["alert_count"] == 1
    assert world.named(alert) == case and world.cases_of(alert) == [case]
    assert world.last(case) == ("alert_linked", "system", {
        "alert_id": alert,
        "reason": "The alert named this case, and the case did not list it."})
    shown = world.page(case)["timeline"][-1]
    assert (shown["change"], shown["actor"], shown["ref"]) == ("alert_linked", "system", alert)
    assert world.said() == [
        "cases: alert %s named case %s, which did not list it; case %s lists it now"
        % (alert, case, case),
        "cases: the check of the alerts in cases is done. Cases read: 1. Alerts that "
        "name a case read: 1. Alerts put right: 1. Alerts that could not be put right: 0."]
    # the one change is in the audit trail, in the name of the system
    changes = world.store.drain_audit()[audited:]
    assert [(event["action"], event["actor"]["id"], event["resource"]["id"])
            for event in changes] == [("case.update", "system", case)]


def test_an_alert_that_names_a_case_which_is_gone_names_none(world):
    gone, nothing = world.alert(), world.alert()
    world.old_patch(gone, "case_that_was_never_opened")
    world.store.patch("alerts", nothing, {"case_id": ""})       # written by hand
    world.check()
    assert world.named(gone) is None and world.named(nothing) is None
    assert world.cases_of(gone) == [] and world.store.count("cases") == 0
    assert world.said()[0] == ("cases: alert %s named case case_that_was_never_opened, "
                               "which is gone; it names no case now" % gone)


def test_an_alert_that_a_case_lists_and_that_names_none_names_that_case(world):
    """No link that either side recorded is dropped: the case keeps the alert, and the
    alert says so again. The case record is not written."""
    alert = world.alert()
    case = world.case("Keys of deploy-bot", alerts=[alert])
    world.old_patch(alert, None)
    assert world.named(alert) is None and world.listed(case) == [alert]  # as it was left
    before = world.store.get("cases", case).version
    audited = len(world.store.drain_audit())
    world.check()
    assert world.named(alert) == case and world.listed(case) == [alert]
    assert world.store.get("cases", case).version == before
    assert world.said()[0] == (
        "cases: alert %s named no case and was listed by case %s; it is in case %s, "
        "which lists it" % (alert, case, case))
    # the one change is in the audit trail, in the name of the system
    changes = world.store.drain_audit()[audited:]
    assert [(event["action"], event["actor"]["id"], event["resource"]["id"])
            for event in changes] == [("alert.update", "system", alert)]


def test_an_alert_that_names_another_case_than_the_one_that_lists_it_is_in_that_one(world):
    """An alert that is in a case is not moved by naming another: that is refused today,
    and the earlier release wrote the name and moved nothing."""
    alert = world.alert()
    holds = world.case("Keys of deploy-bot", alerts=[alert])
    other = world.case("Sign-ins from a new country")
    world.old_patch(alert, other)
    world.check()
    assert world.named(alert) == holds and world.cases_of(alert) == [holds]
    assert world.listed(other) == [] and world.last(other)[0] == "created"


def test_an_alert_that_two_cases_list_stays_in_the_one_it_names(world):
    alert = world.alert()
    first = world.case("Keys of deploy-bot", alerts=[alert])
    world.old_patch(alert, None)                    # the alert looks free, and is linked
    second = world.case("Sign-ins from a new country", alerts=[alert])
    assert world.cases_of(alert) == sorted([first, second])              # as it was left
    world.later()
    world.check()
    assert world.cases_of(alert) == [second] and world.named(alert) == second
    assert world.listed(first) == []
    assert world.last(first) == ("alert_unlinked", "system", {
        "alert_id": alert,
        "reason": "The alert is in case %s. An alert is in one case." % second})
    assert world.last(second)[0] == "alert_linked" and "reason" not in world.last(second)[2]


def test_an_alert_that_two_cases_list_and_that_names_neither_stays_where_it_was_linked_last(
        world):
    alert = world.alert()
    older = world.case("Keys of deploy-bot")
    newer = world.case("Sign-ins from a new country", alerts=[alert])
    world.later()
    world.old_patch(alert, None)
    linked = call(world.app, world.app.router, "POST", "/v1/cases/%s/alerts" % older,
                  {"alerts": [alert]})
    assert linked.status in (200, 201), linked.json_body()
    world.old_patch(alert, None)
    assert world.cases_of(alert) == sorted([older, newer])               # as it was left
    world.later()
    world.check()
    assert world.cases_of(alert) == [older] and world.named(alert) == older
    assert world.listed(newer) == [] and world.last(newer)[0] == "alert_unlinked"


def test_an_alert_that_names_a_case_which_was_merged_away_goes_where_the_merge_went(world):
    """The merge moved the alerts the case listed. This one it did not list, so it was
    left behind, naming a case that only points at another."""
    alert = world.alert()
    source, target = world.case("Keys of deploy-bot"), world.case("Deploy-bot takeover")
    world.old_patch(alert, source)
    world.merge(target, source)
    world.later()
    world.check()
    assert world.cases_of(alert) == [target] and world.named(alert) == target
    assert world.listed(source) == []
    assert world.last(target) == ("alert_linked", "system", {
        "alert_id": alert,
        "reason": "The alert named case %s, which was merged into this case." % source})


def test_an_alert_that_a_merged_case_lists_goes_where_the_merge_went(world):
    """An earlier release let an alert be linked to a case that had been merged away.
    Both sides agree there, and the alert is where nobody works: a merged case holds
    nothing. It goes to the case the merge went to, through every merge since."""
    alert = world.alert()
    source, middle, target = (world.case("Keys of deploy-bot"),
                              world.case("Deploy-bot takeover"), world.case("Build host"))
    world.merge(middle, source)
    world.merge(target, middle)
    world.old_link(alert, source)
    assert world.cases_of(alert) == [source] and world.named(alert) == source
    world.later()
    world.check()
    assert world.cases_of(alert) == [target] and world.named(alert) == target
    assert world.last(target) == ("alert_linked", "system", {
        "alert_id": alert,
        "reason": "The alert was in case %s, which was merged into this case." % source})
    assert world.last(source) == ("alert_unlinked", "system", {
        "alert_id": alert,
        "reason": "This case was merged into case %s, and the alert is there." % target})
    assert world.said()[0] == (
        "cases: alert %s named case %s and was listed by case %s; it is in case %s, into "
        "which case %s was merged, and %s no longer lists it"
        % (alert, source, source, target, source, source))


def test_an_alert_that_a_merged_case_lists_stays_when_the_other_case_is_gone(world):
    alert = world.alert()
    source, target = world.case("Keys of deploy-bot"), world.case("Deploy-bot takeover")
    world.merge(target, source)
    world.old_link(alert, source)
    gone = call(world.app, world.app.router, "DELETE", "/v1/cases/%s" % target)
    assert gone.status in (200, 204), gone.json_body()
    before = world.versions()
    assert world.check()["settled"] == 0
    assert world.versions() == before and world.said() == []
    assert world.cases_of(alert) == [source] and world.named(alert) == source


def test_an_alert_that_names_a_case_which_is_full_names_none(world, monkeypatch):
    monkeypatch.setattr(manager_module, "MAX_ALERTS", 2)
    full = world.case("Keys of deploy-bot", alerts=[world.alert(), world.alert()])
    alert = world.alert()
    world.old_patch(alert, full)
    world.check()
    assert world.named(alert) is None and len(world.listed(full)) == 2
    assert world.said()[0] == ("cases: alert %s named case %s, which holds as many alerts "
                               "as a case may; it names no case now" % (alert, full))


def test_what_agrees_is_read_and_not_written(world):
    one, two, free = world.alert(), world.alert(), world.alert()
    case = world.case("Keys of deploy-bot", alerts=[one, two])
    world.case("Sign-ins from a new country")
    # a case may list an alert that is gone: its page says so, and nothing is settled
    world.store.delete("alerts", two)
    before = world.versions()
    answer = world.check()
    assert answer == {"done": True, "cases": 2, "alerts": 1, "settled": 0, "failed": 0}
    assert world.versions() == before and world.said() == []
    assert world.listed(case) == [one, two] and world.named(free) is None


def test_a_tick_reads_a_few_pages_and_the_ticks_after_the_end_read_nothing(world, monkeypatch):
    from trailgrep.cases import links
    assert links.PAGE * links.PAGES <= 10000        # a tick stays a short piece of work
    monkeypatch.setattr(links, "PAGE", 2)
    monkeypatch.setattr(links, "PAGES", 2)
    alerts = [world.alert() for _ in range(5)]
    for number, alert in enumerate(alerts):
        world.old_patch(alert, world.case("Case %d" % number))
    reads = []
    real = world.store.list

    def counted(kind, filters=None, limit=100, cursor=None, *more, **options):
        if filters is None or filters == {"case_id": {"exists": True}}:
            reads.append((kind, limit))             # a page of the walk
        return real(kind, filters, limit, cursor, *more, **options)

    monkeypatch.setattr(world.store, "list", counted)
    seen = []
    for _ in range(3):
        seen.append(world.cases.tick(world.now))
    assert [(answer["done"], answer["cases"], answer["alerts"]) for answer in seen] == [
        (False, 4, 0), (False, 5, 2), (True, 5, 5)]
    assert reads == [("cases", 2)] * 3 + [("alerts", 2)] * 3
    assert seen[-1]["settled"] == 5 and seen[-1]["failed"] == 0
    assert world.cases.tick(world.now) == seen[-1] and len(reads) == 6
    for alert in alerts:
        assert world.cases_of(alert) == [world.named(alert)]


def test_an_alert_that_cannot_be_settled_does_not_stop_the_check(world, monkeypatch):
    from trailgrep.cases import links
    stuck, fine = world.alert(), world.alert()
    case = world.case("Keys of deploy-bot")
    world.old_patch(stuck, case)
    world.old_patch(fine, case)
    real = links.settle

    def settle(manager, alert_id, *more):
        if alert_id == stuck:
            raise BusyError("Another change is still being written.")
        return real(manager, alert_id, *more)

    monkeypatch.setattr(links, "settle", settle)
    answer = world.check()
    assert (answer["settled"], answer["failed"]) == (1, 1)
    assert world.listed(case) == [fine]
    assert any(stuck in line and "tried again after the next start" in line
               for line in world.said())
    # the next start: a new process, a new walk
    monkeypatch.setattr(links, "settle", real)
    again = CaseManager(world.store, now=lambda: world.now, services=world.app.services)
    while not again.tick(world.now)["done"]:
        pass
    assert world.listed(case) == [fine, stuck]


# -- the check and another writer on one case at the same moment ------------------------


def hold_first_after_its_read(store, kind):
    """Stop the thread named `first` when it has read a record of `kind` for the first
    time: it holds a copy now and has written nothing. Returns (reached, go, held);
    `held` is empty as long as the thread has not come that far."""
    reached, go = threading.Event(), threading.Event()
    real = store._need_row
    held = []

    def need_row(conn, spec, record_id):
        row = real(conn, spec, record_id)
        if spec.name == kind and not held and threading.current_thread().name == "first":
            held.append(True)
            reached.set()
            assert go.wait(WAIT), "the check was never let go"
        return row

    store._need_row = need_row
    return reached, go, held


def tell_when_second_waits(store, moved):
    """Set `moved` when the thread named `second` finds the write lock of `store` taken."""
    real = store._begin

    def begin(conn, wait):
        if not wait or threading.current_thread().name != "second":
            return real(conn, wait)
        try:
            return real(conn, False)
        except BusyError:
            moved.set()
        return real(conn, True)

    store._begin = begin


@pytest.mark.parametrize("stores", ["two threads on one store",
                                    "two stores on one database file"])
def test_a_note_added_while_the_check_puts_an_alert_into_the_case_is_kept(tmp_path, stores):
    """The check writes the case whole, with the alert in its list. It reads the case
    and writes it under one lock, so what another writer stored in between is in what
    it writes."""
    from trailgrep.cases.links import settle
    path = str(tmp_path / "trailgrep.db")
    one = Store(path, env={})
    two = one if stores == "two threads on one store" else Store(path, env={})
    try:
        first = CaseManager(one, now=lambda: START, services={})
        second = CaseManager(two, now=lambda: START, services={})
        case = first.create({"title": "Keys of deploy-bot"}, actor="usr_ana")
        alert = one.create("alerts", {"rule_id": "r1", "title": "Key created",
                                      "severity": "high", "case_id": case.id,
                                      "time": "2026-12-24T09:00:00.000Z"})
        reached, go, held = hold_first_after_its_read(one, "cases")
        moved = threading.Event()
        tell_when_second_waits(two, moved)
        out = {}

        def run(name, work, done):
            try:
                out[name] = work()
            except Exception as err:  # noqa: BLE001 - shown by the check below
                out[name] = err
            finally:
                done.set()

        threads = [
            threading.Thread(target=run, name="first", args=(
                "first", lambda: settle(first, alert.id), reached)),
            threading.Thread(target=run, name="second", args=(
                "second", lambda: second.add_note(case.id, "Seen from 198.51.100.7",
                                                  actor="usr_ben"), moved))]
        threads[0].start()
        assert reached.wait(WAIT), "the check never read the case"
        threads[1].start()
        assert moved.wait(WAIT), "the note was neither added nor made to wait"
        go.set()
        for thread in threads:
            thread.join(WAIT)
            assert not thread.is_alive(), "%s never finished" % thread.name
        for name in ("first", "second"):
            assert not isinstance(out[name], Exception), repr(out[name])
        assert out["first"] and held == [True], "the check did not get as far as the case"
        body = one.get("cases", case.id).body
        assert [note["text"] for note in body["notes"]] == ["Seen from 198.51.100.7"]
        assert body["alerts"] == [alert.id]
    finally:
        if two is not one:
            two.close()
        one.close()
