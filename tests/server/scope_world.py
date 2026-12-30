"""A whole server (every route module, every service) with alerts made from events of
chosen indexes: what the tests of a data scope outside the search routes start from.

Every request goes through `App.handle`; nothing here opens a socket.
"""

import os
import sys

import yaml
from server_testlib import PASSWORD, Client, make_app

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "detect"))

from detect_fixtures import SPEC_RULE, T0, key_event  # noqa: E402

RULE = "aws.iam.access-key-created-for-another-user"
RULE_NAME = "IAM access key created for another user"
#: A value only events of a hidden index hold: no answer to a limited caller has it.
MARK = "XSECRETX"


def whole_app(tmp_path, logs, clock, **options):
    return make_app(tmp_path, logs, clock, route_modules=None, service_modules=None,
                    **options)


def raise_alerts(app, admin, clock, placed):
    """Save the shipped example rule and raise one alert for each `(index, actor, target)`
    of `placed`: the event is in that index, and the alert's title names both. Returns
    the alert ids by actor."""
    clock.now = T0
    doc = yaml.safe_load(SPEC_RULE)
    doc["sinks"] = []
    assert admin.post("/v1/rules", doc).status == 201
    service = app.services["detect"]
    clock.now = T0 + 700
    for number, (index, actor, target) in enumerate(placed):
        event = key_event(650 + number, actor=actor, target=target, _id="k%d" % number)
        app.engine.add(index, [dict(event)])
        service.observer(index)(event)
    service.tick(T0 + 720)
    service.drain()
    clock.now = T0 + 730
    listed = admin.get("/v1/alerts").json_body()
    assert listed["total"] == len(placed), listed
    return {item["group_value"].rsplit("/", 1)[-1]: item["id"] for item in listed["items"]}


def add_role(admin, name, permissions, **scope):
    made = admin.post("/v1/roles", {"name": name, "permissions": list(permissions),
                                    "data_scope": scope})
    assert made.status == 201, made.data()
    return name


def sign_in(app, admin, username, *roles):
    created = admin.post("/v1/users", {"username": username, "password": PASSWORD,
                                       "roles": list(roles)})
    assert created.status == 201, created.data()
    client = Client(app)
    assert client.login(username).status == 200
    client.username = username
    return client


def actors(listing):
    return sorted(item["group_value"].rsplit("/", 1)[-1] for item in listing["items"])


def text_of(response):
    data = response.body
    if not isinstance(data, (bytes, bytearray)):
        data = b"".join(data)
    return bytes(data).decode("utf-8", "replace")
