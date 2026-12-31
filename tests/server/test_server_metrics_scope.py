"""The metrics page is for a caller whose data scope hides nothing.

`GET /metrics` is one page for the whole server. It counts the alerts in the store by
status, the alerts raised, the events ingested and the events queries read, whatever
index they are of. It asked for `settings:read` and for nothing else, so a caller whose
roles read one index read there how many alerts and events the other indexes hold: their
alert list said one alert and the page said three.

Now a caller who signed in reads the page only when their data scope is not limited. The
metrics token of a monitoring system opens it as before. The whole server answers here
(every route module, every service), through `App.handle`.
"""

import re

import pytest
from scope_world import add_role, raise_alerts, sign_in, whole_app
from server_testlib import Client, Clock, audit_events, error_code

TOKEN = "scrape-token-0123456789abcdef"
READ = ["settings:read", "alerts:read", "query:run", "indexes:read", "rules:read"]
#: With the permissions of the built-in indexes as well: nothing is hidden from this role.
EVERYTHING = READ + ["audit:read", "usage:read"]


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    made = whole_app(tmp_path, [], clock, config={"metrics_token": TOKEN})
    yield made
    made.close()


@pytest.fixture
def admin(app):
    client = Client(app)
    assert client.setup().status == 201
    return client


@pytest.fixture
def world(app, admin, clock):
    """Three alerts of one rule: alice's event is in `main`, the others in `secret`."""
    return raise_alerts(app, admin, clock, [
        ("main", "alice", "deploy-bot"), ("secret", "zed", "deploy-1"),
        ("secret", "yan", "deploy-2")])


def open_alerts(page):
    found = re.search(r'^trailgrep_alerts\{status="open"\} (\S+)$', page, re.M)
    return float(found.group(1)) if found else None


def text(response):
    data = response.data()
    return bytes(data).decode("utf-8", "replace")


def test_a_caller_who_sees_a_part_of_the_data_does_not_read_the_page(world, app, admin):
    assert open_alerts(text(admin.get("/metrics"))) == 3
    scopes = {"main-only": dict(indexes=["main"]),
              "pattern": dict(indexes=["m*"]),
              "rows": dict(indexes=["*"], restriction_filter="not userIdentity.userName=zed"),
              "fields": dict(indexes=["*"], masked_fields=["userIdentity.arn"]),
              "nothing": dict(indexes=[])}
    answers = set()
    for number, (name, scope) in enumerate(sorted(scopes.items())):
        add_role(admin, name, READ, **scope)
        who = sign_in(app, admin, "who%d@example.com" % number, name)
        refused = who.get("/metrics")
        assert refused.status == 403 and error_code(refused) == "forbidden", (name, refused.status)
        body = text(refused)
        assert "trailgrep_alerts" not in body and "# TYPE" not in body, name
        assert refused.json_body()["error"]["reason"] == "data_scope"
        # The refusal is the same for all of them and holds no figure.
        assert not re.search(r"\d", refused.json_body()["error"]["message"]), name
        answers.add(refused.json_body()["error"]["message"])
    assert len(answers) == 1 and "metrics token" in answers.pop()
    denied = [event for event in audit_events(app) if event["action"] == "access.denied"]
    assert len(denied) == len(scopes)


def test_the_page_would_have_said_more_than_the_alert_list(world, app, admin):
    add_role(admin, "main-only", READ, indexes=["main"])
    lee = sign_in(app, admin, "lee@example.com", "main-only")
    assert lee.get("/v1/alerts").json_body()["total"] == 1
    assert lee.get("/metrics").status == 403
    assert open_alerts(text(admin.get("/metrics"))) == 3, "nothing changed for the others"


def test_a_caller_from_whom_nothing_is_hidden_reads_the_page(world, app, admin):
    add_role(admin, "all-of-it", EVERYTHING, indexes=["*"])
    eve = sign_in(app, admin, "eve@example.com", "all-of-it")
    page = eve.get("/metrics")
    assert page.status == 200 and open_alerts(text(page)) == 3
    # Two roles are judged together: one that reads everything lifts the other's filter.
    add_role(admin, "rows", READ, indexes=["*"],
             restriction_filter="not userIdentity.userName=zed")
    made = admin.post("/v1/users", {"username": "two@example.com",
                                    "password": "walnut-tram-Signal-88",
                                    "roles": ["rows", "all-of-it"]})
    assert made.status == 201, made.data()
    two = Client(app)
    assert two.login("two@example.com").status == 200
    assert two.get("/metrics").status == 200


def test_the_metrics_token_reads_the_page_as_before(world, app, admin):
    scraper = Client(app)
    page = scraper.get("/metrics", headers={"Authorization": "Bearer " + TOKEN})
    assert page.status == 200 and open_alerts(text(page)) == 3
    # An API key of a caller who sees a part is no such token.
    add_role(admin, "main-only", READ, indexes=["main"])
    lee = sign_in(app, admin, "lee@example.com", "main-only")
    made = lee.post("/v1/api-keys", {"name": "scrape"})
    assert made.status == 201, made.data()
    assert Client(app, key=made.json_body()["key"]).get("/metrics").status == 403
