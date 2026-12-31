"""A pinned event is judged as a stored event only when the server read it from an index.

docs/site/admin/data-scope.md: "A case is shown only when the caller may see every linked
alert and every pinned event in full, with nothing withheld."

A mask is a path in the stored event and a restriction filter reads its fields. A pin
keeps a copy, and the copy could be sent in by whoever pinned it. It was judged by its
paths and by the index it claimed, so a reader with a limited data scope was shown

- a row that a query had changed: after `rename userIdentity as actor` the masked
  `userIdentity.arn` lies at `actor.arn`, and after `eval team="a"` the row passes the
  filter `team=a`;
- an event of an index they may not read, under the name of one they may;
- an event that their filter hides, when the copy was made by someone whose role masks
  the field the filter reads.

The server now writes down on the pin that it read the event from an index itself, from
which, and whether the copy is the whole event. A copy without that record says nothing
about a stored event, and a reader with a limited scope does not see the case.

The real server app, with the fake engine. No socket is opened.
"""

import copy

import pytest

from test_cases_server import make

from trailgrep.api.testing import call
from trailgrep.auth import Principal

ARN = "arn:aws:iam::111122223333:user/alice"
A1 = {"_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_id": "a1",
      "eventName": "CreateAccessKey", "team": "a", "sourceIPAddress": "203.0.113.9",
      "userIdentity": {"arn": ARN, "userName": "alice"}}
B1 = dict(A1, _id="b1", team="b", _time="2026-12-20T10:00:02.000Z")
V1 = dict(A1, _id="v1", _time="2026-12-20T10:00:03.000Z")
PERMISSIONS = ["cases:read", "cases:write", "query:run"]


class World(object):
    """The app with the events `a1` (team a) and `b1` (team b) in `prod` and `v1` in
    `vault`, an administrator, and callers made by `caller(name, **data scope)`."""

    def __init__(self, tmp_path):
        self.app, self.admin = make(tmp_path)
        try:
            for name in ("prod", "vault"):
                self.app.store.create("indexes", {"name": name})
        except Exception as err:  # noqa: BLE001 - index records belong to someone else
            pytest.skip("an index record could not be made here: %s" % err)
        self.app.engine.add("prod", [dict(A1), dict(B1)])
        self.app.engine.add("vault", [dict(V1)])
        self.roles = set()

    def send(self, method, path, body=None, who=None):
        return call(self.app, self.app.router, method, path, body,
                    principal=self.admin if who is None else who)

    def caller(self, name, role=None, **scope):
        role = role or "role-" + name
        if role not in self.roles:
            scope.setdefault("indexes", ["*"])
            made = self.send("POST", "/v1/roles", {"name": role, "permissions": PERMISSIONS,
                                                   "data_scope": scope})
            assert made.status == 201, made.json_body()
            self.roles.add(role)
        record = self.app.auth.create_user(name, roles=[role])
        return Principal("user", user_id=record.id, username=name)

    def case(self, title="Key"):
        made = self.send("POST", "/v1/cases", {"title": title})
        assert made.status == 201, made.json_body()
        return made.json_body()["id"]

    def pin(self, case_id, body, who=None, status=201):
        made = self.send("POST", "/v1/cases/%s/pins" % case_id, body, who)
        assert made.status == status, made.json_body()
        return made.json_body()

    def found(self, query, who=None):
        """The events a search returns, as a client gets them."""
        answer = self.send("POST", "/v1/query", {"query": query}, who)
        assert answer.status == 200, answer.json_body()
        return answer.json_body()["events"]

    def sees(self, who, case_id):
        """True when the case is there for this caller: its page, its list entry, its
        timeline and its export agree."""
        page = self.send("GET", "/v1/cases/" + case_id, who=who)
        listed = self.send("GET", "/v1/cases", who=who).json_body()
        others = [self.send("GET", "/v1/cases/%s/%s" % (case_id, part), who=who).status
                  for part in ("timeline", "export")]
        shown = page.status == 200
        assert page.status in (200, 404), page.json_body()
        assert others == [200 if shown else 404] * 2
        assert (case_id in [item["id"] for item in listed["items"]]) is shown
        return shown

    def stored(self, case_id):
        return self.app.store.get("cases", case_id).body["pins"]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


# --------------------------------------------------------------------------- copies sent in


def test_a_row_that_a_query_changed_is_not_shown_to_a_reader_with_a_mask(world):
    masked = world.caller("mia", masked_fields=["userIdentity.arn"])
    rows = world.found("_index=prod _id=a1 | rename userIdentity as actor")
    assert rows[0]["actor"]["arn"] == ARN and "userIdentity" not in rows[0]
    case_id = world.case()
    world.pin(case_id, {"event": rows[0], "origin": {"index": "prod"}})
    assert world.sees(world.admin, case_id)
    # The masked value lay at a path the mask does not name.
    assert not world.sees(masked, case_id)
    assert ARN not in world.send("GET", "/v1/cases/" + case_id, who=masked).body.decode()


def test_a_row_that_a_query_made_pass_a_filter_is_not_shown(world):
    team_a = world.caller("tia", restriction_filter="team=a")
    rows = world.found('_index=prod _id=b1 | eval team="a"')
    assert rows[0]["team"] == "a"
    case_id = world.case()
    world.pin(case_id, {"event": rows[0], "origin": {"index": "prod"}})
    assert not world.sees(team_a, case_id)


def test_a_copy_under_the_name_of_another_index_is_not_shown(world):
    prod_only = world.caller("pat", indexes=["prod"])
    said = dict(world.found("_index=vault _id=v1")[0], _index="prod")
    first, second = world.case("said in the event"), world.case("said beside it")
    world.pin(first, {"event": said})
    world.pin(second, {"event": dict(V1), "origin": {"index": "prod"}})
    assert not world.sees(prod_only, first) and not world.sees(prod_only, second)


def test_an_index_said_beside_an_event_id_does_not_stand_for_where_it_was_read(world):
    prod_only = world.caller("pat", indexes=["prod"])
    case_id = world.case()
    pin = world.pin(case_id, {"event_id": "v1", "origin": {"index": "prod"}})
    assert pin["index"] == "vault" and pin["origin"]["index"] == "vault"
    assert not world.sees(prod_only, case_id)


# --------------------------------------------------------------------------- events read


def test_an_event_the_server_read_is_judged_as_the_stored_event(world):
    case_id = world.case()
    pin = world.pin(case_id, {"event_id": "a1", "index": "prod"})
    assert pin["event"]["userIdentity"]["arn"] == ARN
    assert world.stored(case_id)[0]["stored"]["index"] == "prod"
    assert world.stored(case_id)[0]["stored"]["whole"] is True
    assert "stored" not in pin and "stored" not in pin["origin"]
    for name, scope, shown in (
            ("nomask", {"masked_fields": ["requestParameters.password"]}, True),
            ("arn", {"masked_fields": ["userIdentity.arn"]}, False),
            ("teama", {"restriction_filter": "team=a"}, True),
            ("teamb", {"restriction_filter": "team=b"}, False),
            ("notb", {"restriction_filter": "NOT team=b"}, True),
            ("prod", {"indexes": ["prod"]}, True),
            ("vault", {"indexes": ["vault"]}, False)):
        assert world.sees(world.caller(name, **scope), case_id) is shown, name


def test_the_event_itself_is_shown_when_it_is_the_one_in_the_index(world):
    team_a = world.caller("tia", restriction_filter="team=a")
    as_found = world.found("_index=prod _id=a1")[0]
    same, edited, gone = world.case("same"), world.case("edited"), world.case("gone")
    world.pin(same, {"event": as_found})
    world.pin(edited, {"event": dict(as_found, sourceIPAddress="198.51.100.1")})
    world.pin(gone, {"event": dict(as_found, _id="past-retention")})
    assert world.stored(same)[0]["stored"] == dict(world.stored(same)[0]["stored"],
                                                   index="prod", whole=True)
    assert "stored" not in world.stored(edited)[0] and "stored" not in world.stored(gone)[0]
    assert world.sees(team_a, same)
    assert not world.sees(team_a, edited) and not world.sees(team_a, gone)
    # Whoever is not limited sees every pin, checked or not.
    assert all(world.sees(world.admin, case_id) for case_id in (same, edited, gone))


def test_the_copy_that_is_kept_is_the_one_the_server_read(world):
    """`_all` is the text of an event for word search. It is not compared, so what a
    client puts there must not ride along with an event that was found."""
    team_a = world.caller("tia", restriction_filter="team=a")
    as_found = world.found("_index=prod _id=a1")[0]
    case_id, other = world.case(), world.case("another id")
    pin = world.pin(case_id, {"event": dict(as_found, _all="a row of team b, in other words")})
    assert "_all" not in pin["event"] and "_all" not in world.stored(case_id)[0]["event"]
    assert world.sees(team_a, case_id)
    # The id beside the event names another event: the copy is not that one.
    world.pin(other, {"event": as_found, "event_id": "b1"})
    assert "stored" not in world.stored(other)[0]
    assert not world.sees(team_a, other)


def test_what_was_read_cannot_be_sent(world):
    team_a = world.caller("tia", restriction_filter="team=a")
    case_id = world.case()
    made_up = {"_id": "zz", "team": "a"}
    refused = world.pin(case_id, {"event": made_up, "stored": {"index": "prod", "whole": True}},
                        status=400)
    assert "stored" in refused["error"]["message"]
    world.pin(case_id, {"event": made_up,
                        "origin": {"index": "prod", "stored": {"index": "prod", "whole": True}}})
    assert "stored" not in world.stored(case_id)[0]
    assert "stored" not in world.stored(case_id)[0]["origin"]
    assert not world.sees(team_a, case_id)


# --------------------------------------------------------------------------- limited pinners


def test_a_caller_with_a_limited_scope_keeps_the_case_they_pin_to(world):
    """A contractor reads team a without the address. What they pin is a copy without
    the address: they and their colleagues see the case, and so does a reader whose role
    hides no more. A filter of another role cannot be asked of a copy that lacks fields."""
    contractor = world.caller("cory", role="contractor", restriction_filter="team=a",
                              masked_fields=["sourceIPAddress"])
    colleague = world.caller("cole", role="contractor")
    case_id = world.case()
    pin = world.pin(case_id, {"event_id": "a1", "index": "prod"}, who=contractor)
    assert "sourceIPAddress" not in pin["event"]
    assert world.stored(case_id)[0]["stored"]["whole"] is False
    assert world.sees(contractor, case_id) and world.sees(colleague, case_id)
    assert world.sees(world.admin, case_id)
    assert world.sees(world.caller("mask", masked_fields=["sourceIPAddress"]), case_id)
    assert world.sees(world.caller("other", masked_fields=["userIdentity.sessionContext"]),
                      case_id)
    assert not world.sees(world.caller("arn", masked_fields=["userIdentity.arn"]), case_id)
    assert not world.sees(world.caller("tia", restriction_filter="team=a"), case_id)
    # The same filter and the same mask under another role name is the same scope.
    assert world.sees(world.caller("twin", restriction_filter="team=a",
                                   masked_fields=["sourceIPAddress"]), case_id)


def test_a_filter_is_not_asked_of_a_copy_that_lacks_the_field_it_reads(world):
    """`b1` is a row of team b. Someone whose role masks `team` pins it: the copy has no
    `team`, and `NOT team=b` would pass on it."""
    blind = world.caller("blake", masked_fields=["team"])
    not_b = world.caller("nora", restriction_filter="NOT team=b")
    assert [event["_id"] for event in world.found("_index=prod", who=not_b)] == ["a1"]
    case_id = world.case()
    pin = world.pin(case_id, {"event_id": "b1", "index": "prod"}, who=blind)
    assert "team" not in pin["event"]
    assert world.sees(blind, case_id)
    assert not world.sees(not_b, case_id)


def test_a_limited_caller_is_refused_a_copy_that_cannot_be_checked(world):
    contractor = world.caller("cory", role="contractor", restriction_filter="team=a",
                              masked_fields=["sourceIPAddress"])
    case_id = world.case()
    for body in ({"event": {"_id": "zz", "team": "a"}},
                 {"event": dict(A1)},                       # with the address they do not read
                 {"event": dict(A1, _id="b1")},
                 {"event": {"team": "a"}, "origin": {"index": "prod"}}):
        refused = world.pin(case_id, body, who=contractor, status=400)
        assert refused["error"]["field"] == "event"
        assert "cannot be checked" in refused["error"]["message"]
    assert world.stored(case_id) == [] and world.sees(contractor, case_id)
    # The event as their own search returns it is the one in the index, as they read it.
    as_found = world.found("_index=prod _id=a1", who=contractor)[0]
    assert "sourceIPAddress" not in as_found
    world.pin(case_id, {"event": as_found}, who=contractor)
    assert world.sees(contractor, case_id)


# --------------------------------------------------------------------------- what is kept


def test_a_pin_from_before_the_record_hides_the_case_from_limited_readers(world):
    team_a = world.caller("tia", restriction_filter="team=a")
    case_id = world.case()
    world.pin(case_id, {"event_id": "a1", "index": "prod"})
    assert world.sees(team_a, case_id)

    def older(body):
        del body["pins"][0]["stored"]
        return body

    record = world.app.store.get("cases", case_id)
    world.app.store.update("cases", case_id, older(copy.deepcopy(record.body)))
    assert not world.sees(team_a, case_id) and world.sees(world.admin, case_id)


def test_a_merge_keeps_what_the_server_read(world):
    team_a = world.caller("tia", restriction_filter="team=a")
    source, target, mixed = world.case("source"), world.case("target"), world.case("mixed")
    world.pin(source, {"event_id": "a1", "index": "prod"})
    merged = world.send("POST", "/v1/cases/%s/merge" % target, {"source": source})
    assert merged.status == 200, merged.json_body()
    assert world.stored(target)[0]["stored"]["index"] == "prod"
    assert world.sees(team_a, target)
    # One pin that cannot be judged hides the case it is merged into.
    world.pin(mixed, {"event": {"_id": "zz", "team": "a"}})
    merged = world.send("POST", "/v1/cases/%s/merge" % target, {"source": mixed})
    assert merged.status == 200, merged.json_body()
    assert not world.sees(team_a, target) and world.sees(world.admin, target)
