"""Who reads what a kept output holds of the built-in indexes.

No index pattern reaches `_audit`, `_usage` or `_detections`, not `*` either: each is
granted by a permission (`audit:read`, `usage:read`, `alerts:read`). A report run and a
kept check of past data hold what one account could read, and are handed out later. The
gate took every caller whose role holds `*` for one who reads everything, so an account
with the built-in role `reader` or `analyst` downloaded the audit events of a run that
an administrator had made over `_audit`, while a search of `_audit` and `GET /v1/audit`
answered 403 for the same account.

A run now names the built-in indexes its account could read, and a caller who is not
limited reads it only when they read each of them. A run that names none of this
(`"open"`, as every run kept before is named) is read only with all three permissions.

On the real server app, whose `query` applies the data scope. The callers of
`Visibility.may_read_output` are walked: the report routes (list, one run, download,
the report's last run) and the routes of a kept check of past data.
"""

import pytest

from trailgrep.api import ApiError
from trailgrep.api.http import Request
from trailgrep.api.router import Router
from trailgrep.api.routes import detections
from trailgrep.api.routes import reports as routes
from trailgrep.api.testing import call
from trailgrep.auth import Principal
from trailgrep.detect.hunt import HuntJobs
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from trailgrep.server.visibility import Visibility
from test_reports_service import NOW, Wire

DAY = 86400.0
EVERY = ["query:run", "dashboards:read", "dashboards:write"]
#: The accounts: Rita and Andy hold built-in roles with `*` and no `audit:read`.
PEOPLE = (("root", "admin"), ("rita", "reader"), ("andy", "analyst"), ("sam", "star"),
          ("ada", "star-audit"), ("uma", "star-usage"), ("al", "star-alerts"),
          ("olga", "main-only"))
#: What each index holds, by a word that is in no other.
WORDS = {"_audit": "user.create", "_usage": "bytes_scanned", "_detections": "Root login",
         "main": "tunnel up"}
#: Who made an output from which index, and which of sam (`*` and no built-in
#: permission), ada (`*` and `audit:read` only) and root (an administrator) read it.
MATRIX = (("sam", "main", {"sam": True, "ada": True, "root": True}),
          ("ada", "_audit", {"sam": False, "ada": True, "root": True}),
          ("uma", "_usage", {"sam": False, "ada": False, "root": True}),
          ("al", "_detections", {"sam": False, "ada": False, "root": True}),
          ("root", "main", {"sam": False, "ada": False, "root": True}),
          ("root", "_audit", {"sam": False, "ada": False, "root": True}))


@pytest.fixture
def site(tmp_path):
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    app = App({"data_dir": str(tmp_path)}, engine=FakeEngine(), clock=lambda: NOW + DAY,
              env={"TRAILGREP_SECRET_KEY": "test-secret-key-for-reports-0007"},
              service_modules=[], route_modules=[], log=lambda message: None)
    at = "2026-12-22T07:%02d:00.000Z"
    app.engine.add("main", [{"_time": at % 1, "msg": "tunnel up"}])
    app.engine.add("audit", [{"_time": at % 2, "action": "user.create",
                              "actor": {"name": "root"}, "target": {"id": "usr_1"}}])
    app.engine.add("usage", [{"_time": at % 3, "metric": "bytes_scanned", "value": 7}])
    app.engine.add("detections", [{"_time": at % 4, "title": "Root login"}])
    for name, more in (("star", []), ("star-audit", ["audit:read"]),
                       ("star-usage", ["usage:read"]), ("star-alerts", ["alerts:read"])):
        app.store.create("roles", {"name": name, "permissions": EVERY + more,
                                   "indexes": ["*"]})
    app.store.create("roles", {"name": "main-only", "permissions": EVERY,
                               "indexes": ["main"]})
    people = {}
    for name, role in PEOPLE:
        user = app.auth.create_user(name, roles=[role])
        people[name] = Principal("user", user_id=user.id, username=name)
    service = ReportService(app, transport=Wire(), runs=RunLog())
    app.services["reports"] = service
    router = Router()
    routes.register(router)
    try:
        yield app, service, router, people
    finally:
        service.stop()
        app.close()


def _as(app, principal, path="/v1/reports/x/run", method="POST"):
    found = Request.build(method, path, principal=principal)
    found.access = app.access.context(principal)
    return found


def _made(app, service, who, index):
    """A report over `index`, made and run by `who`: `(record, run)`."""
    record = service.create({
        "name": "Over %s" % index, "schedule": "daily 08:00", "timezone": "UTC",
        "format": "csv", "range": {"start": "-24h", "end": "now"},
        "sections": [{"title": "All of it", "query": "_index=%s" % index}]}, actor=who)
    run = service.run_now(_as(app, who), record.id, send=False)
    assert run["status"] == "succeeded", run
    return record, run


def _given(app, router, record, run, principal):
    """What `principal` gets of a run through every route that gives a run out:
    `(readable in the list, readable alone, status of the download, its text)`."""
    base = "/v1/reports/%s/runs" % record.id
    listed = [item for item in call(app, router, "GET", base,
                                    principal=principal).json_body()["items"]
              if item["id"] == run["id"]][0]
    one = call(app, router, "GET", "%s/%s" % (base, run["id"]),
               principal=principal).json_body()
    assert listed == one
    assert (one["download"] is None) == (one["readable"] is False)
    got = call(app, router, "GET", "%s/%s/download" % (base, run["id"]),
               principal=principal)
    data = got.body if isinstance(got.body, (bytes, bytearray)) else b""
    return one, got.status, bytes(data).decode("utf-8", "replace")


@pytest.mark.parametrize("name", ("rita", "andy"))
def test_an_account_without_audit_read_gets_no_audit_event_from_a_report_run(site, name):
    app, service, router, people = site
    record, run = _made(app, service, people["root"], "_audit")
    with pytest.raises(ApiError) as refused:        # asked directly: the search says no
        app.query(_as(app, people[name]), "_index=_audit | count", start="-24h", end="now")
    assert refused.value.status == 403
    one, status, text = _given(app, router, record, run, people[name])
    assert one["readable"] is False and one["download"] is None
    assert "files" not in one and "root's access to data" in one["not_readable_reason"]
    assert status == 403 and "run_not_readable" in text and WORDS["_audit"] not in text
    assert service.not_readable(_as(app, people[name]), run) == "scope"
    (row,) = call(app, router, "GET", "/v1/reports",
                  principal=people[name]).json_body()["items"]
    assert "last_complete" not in row and row["last_run_id"] == run["id"]


def test_the_administrator_reads_the_run_and_it_holds_the_audit_events(site):
    app, service, router, people = site
    record, run = _made(app, service, people["root"], "_audit")
    one, status, text = _given(app, router, record, run, people["root"])
    assert one["readable"] is True and status == 200 and WORDS["_audit"] in text
    assert "scope" not in one


@pytest.mark.parametrize("maker, index, readers", MATRIX)
def test_a_run_is_read_by_who_reads_every_built_in_index_its_account_could_read(
        site, maker, index, readers):
    app, service, router, people = site
    record, run = _made(app, service, people[maker], index)
    for name, may in sorted(readers.items()):
        one, status, text = _given(app, router, record, run, people[name])
        assert one["readable"] is may, (maker, index, name)
        assert status == (200 if may else 403), (maker, index, name)
        assert (WORDS[index] in text) is may, (maker, index, name)
    # The account that made it reads it, and an account limited to one index does not.
    assert _given(app, router, record, run, people[maker])[1] == 200
    assert _given(app, router, record, run, people["olga"])[1] == 403


def test_the_name_of_a_run_says_which_built_in_indexes_its_account_could_read(site):
    app, service, _, people = site
    names = {name: Visibility.of(_as(app, people[name])).fingerprint()
             for name in ("root", "rita", "sam", "ada")}
    assert names["root"] == "open+_audit,_detections,_usage"
    assert names["rita"] == "open+_detections"
    assert names["sam"] == "open+" and names["ada"] == "open+_audit"
    limited = Visibility.of(_as(app, people["olga"])).fingerprint()
    assert limited.startswith("scope:") and limited.endswith("+")
    _, run = _made(app, service, people["ada"], "_audit")
    assert run["scope"] == "open+_audit"
    # A name with an index that nobody knows is for nobody: it fails closed.
    root = Visibility.of(_as(app, people["root"]))
    assert root.may_read_output("open+_audit") is True
    assert root.may_read_output("open+_audit,_nothing") is False


@pytest.mark.parametrize("kept", ("open", None, "+_audit", 7))
def test_a_run_kept_from_before_is_read_only_with_all_three_permissions(site, kept):
    """An older release named every run of an account with `*` `"open"`, and so did
    this code. Such a run does not say which built-in indexes it may hold."""
    app, service, router, people = site
    record, run = _made(app, service, people["root"], "_audit")
    old = dict(run, id="rrun_kept_before", scope=kept, slot=None)
    service.log.add(old, service.log.files(run["id"]))
    for name in ("rita", "andy", "sam", "ada", "uma", "al", "olga"):
        one, status, text = _given(app, router, record, old, people[name])
        assert one["readable"] is False and status == 403, (kept, name)
        assert WORDS["_audit"] not in text
    one, status, text = _given(app, router, record, old, people["root"])
    assert one["readable"] is True and status == 200 and WORDS["_audit"] in text
    assert service.log.get(old["id"])["scope"] == kept      # nothing was rewritten


def test_a_limited_account_still_reads_the_run_it_made_before(site):
    """A run of a limited account was named by the hash alone. The hash covers the
    built-in indexes, so the same account reads it; a caller with `*` reads it only
    with all three permissions, because the hash does not show them."""
    app, service, router, people = site
    record, run = _made(app, service, people["olga"], "main")
    assert run["scope"].endswith("+")
    old = dict(run, id="rrun_kept_before", scope=run["scope"][:-1], slot=None)
    service.log.add(old, service.log.files(run["id"]))
    assert _given(app, router, record, old, people["olga"])[1] == 200
    assert _given(app, router, record, old, people["root"])[1] == 200
    assert _given(app, router, record, old, people["sam"])[1] == 403
    assert _given(app, router, record, run, people["sam"])[1] == 200   # the new name says


class _Detect(object):
    """As much of the app as the routes of a kept check of past data ask for."""

    def __init__(self):
        self.hunts = HuntJobs()

    def service(self, name):
        return self


@pytest.mark.parametrize("maker, readers", (
    ("root", {"sam": False, "ada": False, "rita": False, "root": True}),
    ("ada", {"sam": False, "ada": True, "rita": False, "root": True}),
    ("sam", {"sam": True, "ada": True, "rita": True, "root": True}),
    (None, {"sam": False, "ada": False, "rita": False, "root": True})))
def test_a_kept_check_of_past_data_follows_the_same_rule(site, maker, readers):
    """`GET /v1/rules/backtest`, `GET` and `DELETE /v1/rules/backtest/{id}` ask
    `may_read_output` about the name the check was started under. `None` stands for a
    check kept from before, which is named `"open"`, as the check the server itself
    starts after a feed refresh is."""
    app, _, _, people = site
    detect = _Detect()
    name = "open" if maker is None else \
        Visibility.of(_as(app, people[maker])).fingerprint()
    job = detect.hunts.start(lambda job: {"summary": {"rules": 1}, "rules": [
        {"rule_id": "r1", "groups": [{"group_value": "root"}]}]}, 1, maker, name, {})
    assert job.wait(30)
    for who, may in sorted(readers.items()):
        asked = _as(app, people[who], "/v1/rules/backtest", "GET")
        asked.params = {"id": job.id}
        listed = detections.list_backtest_jobs(detect, asked)["items"]
        assert [item["id"] for item in listed] == ([job.id] if may else []), (maker, who)
        for route in (detections.get_backtest_job, detections.cancel_backtest_job):
            if may:
                assert route(detect, asked)["id"] == job.id
            else:
                with pytest.raises(ApiError) as gone:
                    route(detect, asked)
                assert gone.value.status == 404, (maker, who)
