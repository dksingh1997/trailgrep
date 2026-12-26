"""The engine side of the lifecycle features: the Quickwit client's requests (against a
recorded transport, no network) and the fake engine's model of delete tasks."""

import pytest
from lifecycle_testlib import NOW, make_events, stamp

from trailgrep.engine import EngineError, QuickwitEngine, engine_index_id, retention_days_of
from trailgrep.engine.fake import FakeEngine, parse_query_text
from trailgrep.lifecycle import querytext


class Recorded(QuickwitEngine):
    """The client with `_request` answered from a table: `{(method, path): answer}`."""

    def __init__(self, answers):
        QuickwitEngine.__init__(self, "http://engine.invalid:7280")
        self.answers = answers
        self.sent = []

    def _request(self, method, path, body=None, content_type="application/json"):
        self.sent.append((method, path, body))
        answer = self.answers[(method, path)]
        if isinstance(answer, Exception):
            raise answer
        return answer(body) if callable(answer) else answer


MAIN = engine_index_id("main")     # the prefix is a deployment setting
CONFIG = {"version": "0.8", "index_id": MAIN, "doc_mapping": {"mode": "dynamic"},
          "indexing_settings": {"commit_timeout_secs": 10}}


def test_set_retention_puts_the_whole_config_with_the_period():
    held = {"config": dict(CONFIG)}

    def put(body):
        held["config"] = body
        return {"index_config": body}
    engine = Recorded({
        ("GET", "/indexes/" + MAIN): lambda body: {"index_config": held["config"]},
        ("PUT", "/indexes/" + MAIN): put})
    assert engine.retention("main") is None
    assert engine.set_retention("main", 90) == 90
    method, path, sent = [item for item in engine.sent if item[0] == "PUT"][0]
    assert sent == dict(CONFIG, retention={"period": "90 days", "schedule": "daily"})
    assert engine.retention("main") == 90
    # None removes the key: the engine then keeps events for ever.
    assert engine.set_retention("main", None) is None
    assert "retention" not in [item for item in engine.sent if item[0] == "PUT"][-1][2]
    assert held["config"] == CONFIG


@pytest.mark.parametrize("days", [0, -1, True, "30", 1.5])
def test_set_retention_refuses_a_period_that_is_not_whole_days(days):
    engine = Recorded({("GET", "/indexes/" + MAIN): {"index_config": dict(CONFIG)}})
    with pytest.raises(EngineError):
        engine.set_retention("main", days)
    assert [item[0] for item in engine.sent] == ["GET"]


@pytest.mark.parametrize("period, days", [
    ("90 days", 90), ("1 day", 1), ("36 hours", 2), ("2 weeks", 14), ("1 year", 365),
    ("3 months", 90), ("90d", 90), ("30 minutes", 1)])
def test_retention_period_in_days(period, days):
    assert retention_days_of({"retention": {"period": period, "schedule": "daily"}}) == days


def test_a_period_that_cannot_be_read_is_an_error_not_a_guess():
    assert retention_days_of({}) is None and retention_days_of({"retention": None}) is None
    with pytest.raises(EngineError):
        retention_days_of({"retention": {"period": "a fortnight"}})


def test_delete_matching_sends_the_query_and_the_time_range():
    engine = Recorded({("POST", "/%s/delete-tasks" % MAIN): {
        "create_timestamp": 1798110000, "opstamp": 7,
        "delete_query": {"index_uid": MAIN + ":01", "query_ast": "{}"}}})
    assert engine.delete_matching("main", 'user:"u1"', 100, 200) == {
        "opstamp": 7, "create_timestamp": 1798110000}
    assert engine.sent == [("POST", "/%s/delete-tasks" % MAIN,
                            {"query": 'user:"u1"', "start_timestamp": 100,
                             "end_timestamp": 200})]
    engine.delete_matching("main", "*")
    assert engine.sent[-1][2] == {"query": "*"}


def test_delete_tasks_and_splits_are_read_in_one_shape():
    engine = Recorded({
        ("GET", "/%s/delete-tasks" % MAIN): [
            {"create_timestamp": 2, "opstamp": 2, "delete_query": {"query_ast": "b"}},
            {"create_timestamp": 1, "opstamp": 1, "delete_query": {"query_ast": "a"}}],
        ("GET", "/indexes/%s/splits" % MAIN): {"offset": 0, "size": 3, "splits": [
            {"split_state": "Published", "split_id": "s1", "delete_opstamp": 2,
             "create_timestamp": 10, "num_docs": 5},
            {"split_state": "Staged", "split_id": "s2", "create_timestamp": 11, "num_docs": 1},
            {"split_state": "MarkedForDeletion", "split_id": "s0", "delete_opstamp": 0}]}})
    assert [task["opstamp"] for task in engine.delete_tasks("main")] == [1, 2]
    assert engine.splits("main") == [
        {"split_id": "s1", "state": "Published", "delete_opstamp": 2, "create_timestamp": 10,
         "num_docs": 5},
        {"split_id": "s2", "state": "Staged", "delete_opstamp": 0, "create_timestamp": 11,
         "num_docs": 1}]
    # An older engine answers a bare list, with the metadata nested.
    engine.answers[("GET", "/indexes/%s/splits" % MAIN)] = [
        {"split_state": "Published", "split_metadata": {"split_id": "s9", "delete_opstamp": 4}}]
    assert engine.splits("main")[0]["delete_opstamp"] == 4


def test_count_delete_query_asks_with_the_parser_the_delete_task_uses():
    engine = Recorded({("POST", "/_elastic/%s/_search" % MAIN): {
        "hits": {"total": {"value": 12, "relation": "eq"}, "hits": []}}})
    assert engine.count_delete_query("main", 'user:"u1"', 100, 200) == 12
    body = engine.sent[0][2]
    assert body["size"] == 0 and body["track_total_hits"] is True
    asked, time_range = body["query"]["bool"]["filter"]
    assert asked == {"query_string": {"query": 'user:"u1"', "default_operator": "AND"}}
    assert set(time_range["range"]["_time"]) == {"gte", "lt"}
    engine.count_delete_query("main", "*", within={"exists": {"field": "user"}})
    assert engine.sent[1][2]["query"] == {"bool": {"filter": [
        {"exists": {"field": "user"}},
        {"query_string": {"query": "*", "default_operator": "AND"}}]}}


# --------------------------------------------------------------------------- the fake


@pytest.fixture
def engine():
    made = FakeEngine()
    made.add("main", make_events())
    return made


def test_the_fake_keeps_what_set_retention_was_given(engine):
    assert engine.retention("main") is None
    assert engine.set_retention("main", 30) == 30 and engine.retention("main") == 30
    assert engine.set_retention("main", None) is None and engine.retention("main") is None
    with pytest.raises(EngineError):
        engine.set_retention("main", 0)
    with pytest.raises(EngineError):
        engine.retention("nope")


def test_a_delete_task_removes_nothing_until_the_splits_are_mature(engine):
    task = engine.delete_matching("main", 'user.name:"alice"')
    assert task["opstamp"] == 1 and task["create_timestamp"]
    assert len(engine.events("main")) == 30
    [split] = engine.splits("main")
    assert split == {"split_id": "split-main-1", "state": "Published", "delete_opstamp": 0,
                     "num_docs": 30, "create_timestamp": split["create_timestamp"]}
    assert split["create_timestamp"] < task["create_timestamp"]
    assert engine.delete_tasks("main") == [{"opstamp": 1, "query": 'user.name:"alice"',
                                            "create_timestamp": task["create_timestamp"]}]
    assert engine.mature() == 10
    assert len(engine.events("main")) == 20
    assert [split["delete_opstamp"] for split in engine.splits("main")] == [1]
    assert engine.mature() == 0


def test_a_delete_task_does_not_reach_events_added_after_it(engine):
    engine.delete_matching("main", 'user.name:"alice"')
    engine.add("main", [{"_time": stamp(NOW - 10), "user": {"name": "alice"}}])
    assert engine.mature("main") == 10
    left = [event for event in engine.events("main") if event["user"]["name"] == "alice"]
    assert len(left) == 1
    # The later split starts at the newest opstamp, as a new split does in the engine.
    assert [split["delete_opstamp"] for split in engine.splits("main")] == [1, 1]
    engine.delete_matching("main", 'user.name:"alice"')
    assert engine.mature() == 1


def test_the_time_range_of_a_delete_task_picks_splits_not_events(engine):
    # As Quickwit 0.9.3 is reported to behave (its issue 7201): the thirty events are in
    # one split, five of them in the range, and the task removes all that match.
    assert engine.count_delete_query("main", "*", NOW - 600, NOW - 300) == 5
    engine.delete_matching("main", "*", NOW - 600, NOW - 300)
    assert engine.mature() == 30


def test_a_split_outside_the_time_range_of_a_delete_task_is_left_alone(engine):
    engine.splits("main")                                         # seals the thirty
    engine.add("main", [{"_time": stamp(NOW - 86400 * 9), "user": {"name": "alice"}}])
    engine.delete_matching("main", 'user.name:"alice"', NOW - 86400 * 10, NOW - 86400 * 8)
    assert engine.mature() == 1 and len(engine.events("main")) == 30


def test_a_delete_query_that_holds_its_time_range_removes_only_those_events(engine):
    text = querytext.bounded("*", NOW - 600, NOW - 300)
    assert text == "_time:[%d TO %d}" % (NOW - 600, NOW - 300)
    assert engine.count_delete_query("main", text) == 5           # over all time
    engine.delete_matching("main", text, NOW - 600, NOW - 300)
    assert engine.mature() == 5      # events are a minute apart; five in those five minutes
    assert engine.count_delete_query("main", "*", NOW - 600, NOW - 300) == 0
    assert len(engine.events("main")) == 25


def test_a_time_bound_in_query_text_is_epoch_seconds_or_rfc_3339(engine):
    whole = engine.count_delete_query("main", "*")
    assert engine.count_delete_query("main", "_time:[* TO %d}" % (NOW - 300)) == whole - 5
    assert engine.count_delete_query("main", "_time:[%d TO *]" % (NOW - 300)) == 5
    assert engine.count_delete_query(
        "main", "_time:[%s TO *]" % stamp(NOW - 300).replace(":", "\\:")) == 5
    # The end is left out by } and taken in by ].
    edge = NOW - 1                                                # the newest event
    assert engine.count_delete_query("main", "_time:[* TO %d}" % edge) == whole - 1
    assert engine.count_delete_query("main", "_time:[* TO %d]" % edge) == whole
    with pytest.raises(EngineError):
        engine.count_delete_query("main", "_time:[* TO soon}")


def test_a_new_index_under_an_old_name_starts_without_tasks(engine):
    engine.delete_matching("main", "*")
    engine.delete_index("main")
    engine.add("main", make_events(3))
    assert engine.delete_tasks("main") == [] and engine.mature() == 0
    assert len(engine.events("main")) == 3


@pytest.mark.parametrize("text, wanted", [
    ("*", {"match_all": {}}),
    ('user.name:"alice"', {"match_phrase": {"user.name": "alice"}}),
    ("status:[200 TO 299]", {"range": {"status": {"gte": "200", "lte": "299"}}}),
    ("status:{200 TO *]", {"range": {"status": {"gt": "200"}}}),
    ("status:[* TO 200}", {"range": {"status": {"lt": "200"}}}),
    ("user.name:*", {"exists": {"field": "user.name"}}),
    (r"path:[a\ b\:c TO a\ b\:c]", {"range": {"path": {"gte": "a b:c", "lte": "a b:c"}}}),
    ('(a:"x" AND b:"y")', {"bool": {"must": [{"match_phrase": {"a": "x"}},
                                             {"match_phrase": {"b": "y"}}]}}),
    ('a:"x" OR b:"y"', {"bool": {"should": [{"match_phrase": {"a": "x"}},
                                            {"match_phrase": {"b": "y"}}],
                                 "minimum_should_match": 1}}),
    ('(* AND NOT a:"x")', {"bool": {"must": [{"match_all": {}}],
                                    "must_not": [{"match_phrase": {"a": "x"}}]}}),
])
def test_the_query_text_the_fake_reads(text, wanted):
    assert parse_query_text(text) == wanted


@pytest.mark.parametrize("text", ["", "   ", "alice", 'a:"x', "a:[1 TO", "(a:*", 'NOT a:"x"',
                                  "a:alice", 'a:"x" b:"y"', None, 5])
def test_the_fake_refuses_query_text_it_does_not_model(text):
    with pytest.raises(EngineError) as caught:
        parse_query_text(text)
    assert caught.value.status == 400
