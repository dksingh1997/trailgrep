"""A caller with masked fields learns nothing about what the masked fields hold: not from
the shape of an answer, not from its counts, and not from what the engine was asked.

docs/site/admin/data-scope.md: "A filter or a count on a hidden field would give its
values away."

Three things did, for a query that names no masked field:

- an object that held only masked fields came back as `{}`, and an event without the
  object came back without it;
- `user=*` is answered by any value at or below `user`, so it counted the events whose
  `user` holds only the masked `user.email`;
- a bare word, an `ecs.*` field and `field=*` were sent to the engine, which answers on
  the stored event. `NOT s3cr3t` dropped the event that holds the word in a masked
  field, so one search said what the masked field of one event holds; and how often the
  engine was asked, and whether it stopped at the scan limit, followed the hidden hits.

The test that covers all of it: two servers hold the same events but for what the masked
fields hold. A caller with those masks must get the same answer from both, byte for
byte, and the engine must be asked the same and return the same events.

Every request goes through `App.handle` on the whole server.
"""

import json

import pytest

from server_testlib import PASSWORD, Client, Clock, make_app, stamp

from trailgrep.auth.scope import DataScope, Grant
from trailgrep.engine.fake import FakeEngine
from trailgrep.query import ast, parse
from trailgrep.server.scoped import _for_engine
from trailgrep.sources import get_source

MASKS = ["user.email", "secret", "people.email", "sourceIPAddress", "requestParameters.**"]
PERMISSIONS = ["query:run", "indexes:read"]


def trail(number, address, target):
    raw = {"_time": stamp(400 + number), "_type": "aws:cloudtrail", "_id": "c-%d" % number,
           "eventName": "CreateAccessKey", "eventSource": "iam.amazonaws.com",
           "awsRegion": "us-east-1", "sourceIPAddress": address,
           "recipientAccountId": "111122223333",
           "userIdentity": {"type": "IAMUser", "userName": "alice",
                            "accountId": "111122223333"}}
    if target:
        raw["requestParameters"] = {"userName": target}
    raw["ecs"] = get_source("aws:cloudtrail").normalize(raw)
    return raw


def events(hidden):
    """The events of `prod`. What a caller with `MASKS` sees of them is the same for both
    values of `hidden`; what the masked fields hold is not."""
    def plain(number, **more):
        return dict(more, _time=stamp(60 * (number + 1)), _id="m-%d" % number, _type="t",
                    eventName="Probe", msg="hello %d" % number)

    if hidden:
        rows = [plain(0, user={"name": "n0", "email": "n0@example.com"}),
                plain(1, user={"email": "only@example.com"}),
                plain(2, secret="s3cr3t"),
                plain(3, people=[{"email": "p@example.com"}]),
                plain(4, people=[{"email": "q@example.com"}, {"name": "vera"}]),
                plain(5)]
        rows += [trail(number, "198.51.100.7", "deploy-bot") for number in range(4)]
        rows += [dict(plain(10 + number), eventName="Bulk", secret="frequent")
                 for number in range(130)]
    else:
        rows = [plain(0, user={"name": "n0"}), plain(1), plain(2, secret="another"),
                plain(3), plain(4, people=[{"name": "vera"}]), plain(5)]
        rows += [trail(number, "203.0.113.50", None) for number in range(4)]
        rows += [dict(plain(10 + number), eventName="Bulk") for number in range(130)]
    return rows


class World(object):
    def __init__(self, tmp_path, hidden):
        self.engine = FakeEngine()
        self.engine.add("prod", events(hidden))
        self.app = make_app(tmp_path / ("hidden" if hidden else "bare"), clock=Clock(),
                            engine=self.engine, route_modules=None, service_modules=None)
        self.admin = Client(self.app)
        assert self.admin.setup().status == 201
        made = self.admin.post("/v1/roles", {
            "name": "masked", "permissions": PERMISSIONS,
            "data_scope": {"indexes": ["prod"], "masked_fields": MASKS}})
        assert made.status == 201, made.data()
        made = self.admin.post("/v1/users", {"username": "mia", "password": PASSWORD,
                                             "roles": ["masked"]})
        assert made.status == 201, made.data()
        self.masked = Client(self.app)
        assert self.masked.login("mia").status == 200
        self.read = []
        real = self.engine.search

        def search(indexes, body, start=None, end=None):
            out = real(indexes, body, start, end)
            hits = out.get("hits", {})
            self.read.append([json.dumps(body, sort_keys=True), hits.get("total"),
                              [hit["_source"].get("_id") for hit in hits.get("hits") or []]])
            return out

        self.engine.search = search

    def ask(self, text, who=None, **more):
        """`(status, the answer without its timings, what the engine was asked and
        returned)` for one search."""
        del self.read[:]
        answer = (who or self.masked).post("/v1/query", dict({"query": text}, **more))
        return answer.status, _untimed(answer.json_body()), list(self.read)

    def ids(self, text, who=None, **more):
        status, body, _ = self.ask(text, who, **more)
        assert status == 200, body
        return sorted(event["_id"] for event in body["events"])


def _untimed(node):
    if isinstance(node, dict):
        return dict((key, _untimed(value)) for key, value in node.items()
                    if not key.endswith("_ms") and key not in ("query_id", "request_id"))
    if isinstance(node, list):
        return [_untimed(item) for item in node]
    return node


@pytest.fixture
def worlds(tmp_path):
    made = World(tmp_path, True), World(tmp_path, False)
    yield made
    for world in made:
        world.app.close()


QUERIES = [
    "*", "eventName=Probe", "eventName=Probe | sort _time",
    "s3cr3t", "NOT s3cr3t", "_id=m-2 NOT s3cr3t", "frequent", "NOT frequent",
    "frequent OR eventName=Probe", "NOT (frequent OR s3cr3t)", "NOT (NOT frequent)",
    "eventName=Probe NOT only@example.com", "198.51.100.7", "NOT 198.51.100.7", "deploy-bot",
    "ecs.source.ip=198.51.100.7", "NOT ecs.source.ip=198.51.100.7", "ecs.source.ip=*",
    "NOT ecs.source.ip=*", "ecs.user.target.name=deploy-bot", "ecs.user.name=alice",
    "user=*", "NOT user=*", "user:*", "people=*", "NOT people=*", "requestParameters=*",
    "NOT requestParameters=*", "user.name=*", "NOT user.name=*", "eventName=* NOT msg=*",
    "* | stats count() as n", "frequent | stats count() as n",
    "NOT frequent | stats count() as n", "user=* | stats count() as n",
    "NOT s3cr3t | stats count() as n by eventName", "* | stats count() as n by user.name",
    "eventName=Probe | fields user, people",
    "eventName=Probe | sort user | head 3", "eventName=Probe | dedup user",
    "eventName=Probe | top user", "eventName=Probe | rename user as u | fields u",
    "* | stats count() as n by ecs.source.ip", "* | stats values(ecs.user.target.name) as v",
    "* | timechart span=1h count()", "secret=*", "* | stats count() by secret",
    "user.email=*", "**.email=*",
]
#: An aggregate over a field makes the executor ask the engine first what kind of values
#: the field holds, with a count that is not shown. For an object that a masked field
#: lies below, that count includes the hidden values. The answer does not: it is the
#: same on both servers. What the engine returned to that one question is not compared.
PROBED = ["* | stats count(user) as n, dc(people) as d"]
OPTIONS = [{}, {"limit": 1}, {"limit": 5}, {"max_scan": 1}, {"max_scan": 10},
           {"max_scan": 140, "limit": 3}]


def test_nothing_in_an_answer_follows_from_what_the_masked_fields_hold(worlds):
    hidden, bare = worlds
    differing = []
    for text in QUERIES:
        for more in OPTIONS:
            first, second = hidden.ask(text, **more), bare.ask(text, **more)
            if first != second:
                differing.append((text, more, [name for name, a, b in zip(
                    ("status", "answer", "engine"), first, second) if a != b]))
    assert differing == []
    for text in PROBED:
        first, second = hidden.ask(text), bare.ask(text)
        assert first[:2] == second[:2]
        assert [asked for asked, _, _ in first[2]] == [asked for asked, _, _ in second[2]]
    # The two servers do differ: whoever reads everything gets different answers.
    assert hidden.ask("frequent | stats count() as n", hidden.admin)[1]["rows"] == [[130]]
    assert bare.ask("frequent | stats count() as n", bare.admin)[1]["rows"] == [[0]]


def test_an_object_that_held_only_masked_fields_is_not_there(worlds):
    hidden, _ = worlds
    status, body, _ = hidden.ask("eventName=Probe")
    assert status == 200
    shown = dict((event["_id"], event) for event in body["events"])
    assert shown["m-0"]["user"] == {"name": "n0"}
    assert "user" not in shown["m-1"] and "people" not in shown["m-3"]
    assert shown["m-4"]["people"] == [{"name": "vera"}]
    assert "{}" not in json.dumps(body["events"])
    status, body, _ = hidden.ask("eventName=Probe | fields _id, user, people")
    assert status == 200 and "{}" not in json.dumps(body)


def test_a_question_about_presence_is_answered_from_what_the_caller_sees(worlds):
    hidden, _ = worlds
    probes = ["m-%d" % number for number in range(6)]
    assert hidden.ids("eventName=Probe user=*") == ["m-0"]
    assert hidden.ids("eventName=Probe NOT user=*") == probes[1:]
    assert hidden.ids("eventName=Probe user:*") == ["m-0"]
    assert hidden.ids("eventName=Probe people=*") == ["m-4"]
    assert hidden.ids("eventName=Probe user=*", hidden.admin) == ["m-0", "m-1"]
    assert hidden.ids("eventName=Probe people=*", hidden.admin) == ["m-3", "m-4"]
    for text in ("secret=*", "user.email=*", "NOT secret=*"):
        assert hidden.ask(text)[1]["error"]["code"] == "masked_field"


def test_a_guess_at_a_masked_value_is_not_confirmed(worlds):
    hidden, _ = worlds
    probes = ["m-%d" % number for number in range(6)]
    # The event that holds the word in a masked field is not dropped.
    assert hidden.ids("eventName=Probe NOT s3cr3t") == probes
    assert hidden.ids("_id=m-2 NOT s3cr3t") == hidden.ids("_id=m-2 NOT guess") == ["m-2"]
    assert hidden.ids("eventName=Probe NOT only@example.com") == probes
    assert hidden.ids("_id=m-2 NOT s3cr3t", hidden.admin) == []
    assert hidden.ids("eventName=Probe s3cr3t") == []
    assert hidden.ask("NOT frequent | stats count() as n")[1]["rows"] == [[140]]
    assert hidden.ask("NOT ecs.source.ip=198.51.100.7 | stats count() as n")[1]["rows"] == [[140]]
    assert len(hidden.ids("eventName=CreateAccessKey NOT deploy-bot")) == 4
    # A word that is there 130 times in a masked field and a word that is nowhere: the
    # same answer, the engine asked as often, and stopped at the scan limit alike.
    for more in OPTIONS:
        assert hidden.ask("frequent", **more) == hidden.ask("nothinglikeit", **more) \
            or _same_but_text(hidden, more)


def _same_but_text(world, more):
    """The two answers but for the word itself, which the answer may quote."""
    def without(found, word):
        return json.dumps(found, sort_keys=True).replace(word, "WORD")
    return without(world.ask("frequent", **more), "frequent") \
        == without(world.ask("nothinglikeit", **more), "nothinglikeit")


@pytest.mark.parametrize("text", [
    "s3cr3t", "NOT s3cr3t", "eventName=Probe NOT s3cr3t", "x=1 OR NOT s3cr3t",
    "ecs.source.ip=198.51.100.7", "NOT ecs.source.ip=198.51.100.7", "user=*", "NOT user=*",
    "NOT (eventName=Probe user=*)", "people=* OR s3cr3t",
])
def test_the_engine_is_not_asked_what_reads_hidden_data(worlds, text):
    hidden, _ = worlds
    status, _, read = hidden.ask(text)
    assert status == 200 and read
    for body, _, _ in read:
        for word in ("s3cr3t", "ecs.source", "198.51.100.7", '"user"', '"people"'):
            assert word not in body, body


def scope(*masks):
    return DataScope([Grant("r", ["*"], None, list(masks))]).for_index("prod")


@pytest.mark.parametrize("text, asked", [
    ("word", True), ("NOT word", True), ("a=1 word", "a=1"), ("a=1 NOT word", "a=1"),
    ("a=1 OR word", True), ("a=1 OR NOT word", True), ("NOT (a=1 OR word)", "NOT a=1"),
    ("NOT (a=1 word)", True), ("NOT (NOT word)", True), ("a=1 NOT (b=2 NOT word)", "a=1"),
    ("a=1 NOT (b=2 OR NOT word)", "a=1 NOT b=2"),
    ("a=1 (b=2 OR (c=3 word))", "a=1 (b=2 OR c=3)"),
    ("ecs.user.name=x a=1", "a=1"), ("NOT ecs.user.name=x", True),
    ("user=* a=1", "a=1"), ("NOT user=* a=1", "a=1"), ("user.name=* a=1", "user.name=* a=1"),
    ("other=* a=1", "other=* a=1"), ("user=x a=1", "user=x a=1"),
    ("a in (1, 2) word", "a in (1, 2)"),
    ("*", True),
])
def test_what_is_left_of_a_filter_for_the_engine(text, asked):
    """Every event that passes the filter once its masked fields are gone passes what
    is left: a part that reads hidden data counts as true, and as false below `NOT`."""
    found = _for_engine(parse(text).filter, [scope("user.email", "secret")])
    assert found == (asked if asked is True else parse(asked).filter)
    assert found is not False and not isinstance(found, ast.MatchAll)


def test_a_mask_at_any_depth_makes_every_presence_question_one_about_hidden_data():
    deep = [scope("**.email")]
    assert _for_engine(parse("other=* a=1").filter, deep) == parse("a=1").filter
    assert _for_engine(parse("other=x a=1").filter, deep) == parse("other=x a=1").filter
