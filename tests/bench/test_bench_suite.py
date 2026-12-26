"""The query suite and the investigation questions: structure, placeholders and grading."""

from __future__ import annotations

import gzip
import os
from collections import Counter

import pytest

from bench.gen import SCENARIOS
from bench.suite import (
    CLASSES,
    SuiteError,
    build_context,
    count_query,
    grade,
    load_investigations,
    load_queries,
    needed_scenarios,
    placeholders,
    render,
    resolve,
    scope_query,
    split_query,
    substitute,
    to_epoch,
    to_iso,
)

CONTEXT = {
    "sample": {"ip": "203.0.113.10", "count": 7, "flag": True, "tags": ["a", "b"]},
    "scenario": {
        "demo": {
            "entities": {"user": "ana@example.com"},
            "facts": {"ips": ["198.51.100.1", "198.51.100.2"]},
        }
    },
}


# -- placeholders ----------------------------------------------------------------------


def test_substitute_fills_in_values():
    text = "sourceIPAddress={{ sample.ip }} user={{scenario.demo.entities.user}} | head {{ sample.count }}"
    assert substitute(text, CONTEXT) == "sourceIPAddress=203.0.113.10 user=ana@example.com | head 7"
    assert substitute("no placeholders", CONTEXT) == "no placeholders"
    assert substitute("{{ sample.flag }}", CONTEXT) == "true"
    assert substitute("ip:{{ scenario.demo.facts.ips.1 }}", CONTEXT) == "ip:198.51.100.2"


def test_substitute_refuses_missing_and_composite_values():
    with pytest.raises(SuiteError) as caught:
        substitute("{{ sample.missing }}", CONTEXT)
    assert "sample.missing" in str(caught.value)
    with pytest.raises(SuiteError):
        substitute("x {{ scenario.demo.facts.ips.5 }}", CONTEXT)
    with pytest.raises(SuiteError):
        substitute("tags are {{ sample.tags }}", CONTEXT)  # a list cannot be put inside text


def test_render_keeps_types_and_walks_structures():
    assert render("{{ sample.count }}", CONTEXT) == 7
    assert render(" {{ sample.tags }} ", CONTEXT) == ["a", "b"]
    assert render("n={{ sample.count }}", CONTEXT) == "n=7"
    done = render({"a": ["{{ sample.ip }}", 3], "b": {"c": "{{ sample.flag }}"}}, CONTEXT)
    assert done == {"a": ["203.0.113.10", 3], "b": {"c": True}}
    assert resolve("scenario.demo.entities.user", CONTEXT) == "ana@example.com"


def test_placeholders_and_needed_scenarios():
    entry = {
        "query": "a={{ sample.ip }} b={{ scenario.demo.entities.user }}",
        "start": "{{ scenario.other.start }}",
    }
    assert placeholders(entry) == [
        "sample.ip",
        "scenario.demo.entities.user",
        "scenario.other.start",
    ]
    assert needed_scenarios(entry) == ["demo", "other"]


def test_time_helpers():
    assert to_epoch("2026-12-20T10:00:00Z") == 1797760800
    assert to_epoch("2026-12-20T10:00:00.250Z") == 1797760800
    assert to_epoch(1797760800) == 1797760800
    assert to_iso(1797760800) == "2026-12-20T10:00:00Z"
    with pytest.raises(SuiteError):
        to_epoch("yesterday")


def test_query_text_helpers():
    assert split_query("a=b c:d") == ("a=b c:d", "")
    assert split_query("a=b | stats count() by c | sort -count") == (
        "a=b",
        "stats count() by c | sort -count",
    )
    assert split_query('msg:"x | y" | count') == ('msg:"x | y"', "count")
    assert split_query("msg:'it\\'s | fine' | count") == ("msg:'it\\'s | fine'", "count")
    assert split_query("`odd|field`:x | count") == ("`odd|field`:x", "count")
    assert count_query("a=b | stats count() by c") == "a=b | count"
    assert count_query("* | timechart span=1h count()") == "* | count"
    assert count_query("") == "* | count"
    assert scope_query("a=b or c=d | count", "bench-*") == "_index=bench-* (a=b or c=d) | count"
    assert scope_query("* | count", "bench-*") == "_index=bench-* | count"
    assert scope_query("198.51.100.7", "bench-*") == "_index=bench-* (198.51.100.7)"


# -- queries ---------------------------------------------------------------------------


def test_suite_has_thirty_queries_five_per_class():
    raw = load_queries()
    assert len(raw) == 30
    assert Counter(query["class"] for query in raw) == dict((name, 5) for name in CLASSES)
    assert len(set(query["id"] for query in raw)) == 30
    for query in raw:
        assert query["shape"] in ("events", "table")
        assert len(query["description"]) > 20
        stages = split_query(" ".join(query["query"].split()))[1]
        if query["shape"] == "events":
            assert stages == "", query["id"]
        else:
            assert stages, query["id"]
    by_class = dict((name, [q for q in raw if q["class"] == name]) for name in CLASSES)
    assert all("timechart" in q["query"] for q in by_class["time_histogram"])
    assert all("stats" in q["query"] or "top" in q["query"] for q in by_class["count_by_field"])
    assert all("*" in q["query"] for q in by_class["substring"])
    assert all(
        split_query(q["query"])[0].count("=") + split_query(q["query"])[0].count(":") == 0
        for q in by_class["rare_token"]
    )  # bare terms: no field is named


def test_every_placeholder_resolves_against_a_real_answer_key(dataset, context):
    raw = dict((query["id"], query) for query in load_queries())
    queries = load_queries(context)
    assert len(queries) == 30
    time_range = dataset["answer_key"]["time_range"]
    filled = 0
    for query in queries:
        assert placeholders(query) == [], query["id"]
        assert query["query"] == " ".join(query["query"].split())
        assert time_range["start_epoch"] <= query["start"] < query["end"] <= time_range["end_epoch"]
        if placeholders(raw[query["id"]]["query"]):
            filled += 1
            assert query["query"] != " ".join(raw[query["id"]]["query"].split())
        assert isinstance(query["baseline"], dict)
    assert filled >= 18  # most queries take their literals from the dataset
    narrow = [query for query in queries if query["end"] - query["start"] < 6 * 3600]
    assert len(narrow) >= 3


def test_query_literals_come_from_the_dataset(dataset, context):
    queries = dict((query["id"], query) for query in load_queries(context))
    scenarios = context["scenario"]
    assert (
        scenarios["stolen_key_exfil"]["entities"]["attacker_ip"]
        in queries["lookup-ip-cloudtrail"]["query"]
    )
    assert context["sample"]["iam_access_key_id"] in queries["lookup-access-key"]["query"]
    assert (
        queries["rare-new-access-key"]["query"]
        == scenarios["iam_persistence"]["entities"]["new_access_key_id"]
    )
    window = queries["histogram-stolen-key-by-ip"]
    assert window["start"] == to_epoch(scenarios["stolen_key_exfil"]["window_start"])
    assert window["end"] == to_epoch(scenarios["stolen_key_exfil"]["window_end"])
    assert (
        queries["timeline-employee-last-day"]["end"]
        - queries["timeline-employee-last-day"]["start"]
        == 86400
    )


def test_baseline_texts_occur_in_the_raw_files(dataset, context):
    # The fixed strings given to ripgrep are a cheap proof that each query hits real data.
    queries = [query for query in load_queries(context) if query["baseline"].get("rg")]
    assert len(queries) >= 15
    blobs = []
    for entry in dataset["manifest"]["files"]:
        with gzip.open(os.path.join(dataset["root"], entry["path"]), "rb") as handle:
            blobs.append(handle.read().decode("utf-8"))
    for query in queries:
        assert sum(blob.count(query["baseline"]["rg"]) for blob in blobs) >= 1, query["id"]


def test_queries_that_need_a_missing_scenario(dataset):
    key = dict(dataset["answer_key"])
    key["scenarios"] = [
        record for record in key["scenarios"] if record["scenario"] != "stolen_key_exfil"
    ]
    context = build_context(key)
    with pytest.raises(SuiteError):
        load_queries(context)
    kept = load_queries(context, strict=False)
    assert 0 < len(kept) < 30
    assert all(
        "stolen_key_exfil" not in needed_scenarios(query)
        for query in load_queries()
        if query["id"] in set(item["id"] for item in kept)
    )


def test_queries_parse_and_match_with_the_query_package(dataset, context):
    pytest.importorskip("trailgrep.ingest")
    try:
        from trailgrep.query import compile_predicate, parse
    except Exception as err:  # the query package is built separately and may not be there yet
        pytest.skip("trailgrep.query is not available: %s" % err)

    from bench.harness import b0_correctness

    queries = load_queries(context)
    for query in queries:
        parsed = parse(query["query"])
        compile_predicate(parsed.filter)
        parse(scope_query(count_query(query["query"]), "bench-*"))
    specs, errors = b0_correctness.usable_specs(queries)
    assert errors == {}
    counts = b0_correctness.brute_force(dataset["root"], "bench", specs)["counts"]
    assert [name for name, count in counts.items() if count == 0] == []


# -- investigations --------------------------------------------------------------------


def test_twenty_investigations_cover_every_scenario(context):
    raw = load_investigations()
    assert len(raw) == 20 and len(set(item["id"] for item in raw)) == 20
    assert set(item["scenario"] for item in raw) == set(builder.__name__ for builder in SCENARIOS)
    assert set(item["difficulty"] for item in raw) == {"easy", "medium", "hard"}
    questions = load_investigations(context)
    assert len(questions) == 20
    for question in questions:
        assert placeholders(question) == [], question["id"]
        assert question["question"].strip().endswith("?") or question["question"].strip().endswith(
            "."
        )
        assert question["answer"] and all(
            value not in (None, "", []) for value in question["answer"].values()
        )
        assert question["techniques"] == context["scenario"][question["scenario"]]["techniques"]
        assert question["evidence"]
        # The question must not give its own answer away.
        asked = question["question"].lower()
        leaked = [
            key
            for key, value in question["answer"].items()
            if isinstance(value, str) and len(value) > 6 and value.lower() in asked
        ]
        assert leaked == [], (question["id"], leaked)


def test_answers_come_from_the_answer_key(context):
    questions = dict((item["id"], item) for item in load_investigations(context))
    scenarios = context["scenario"]
    persistence = scenarios["iam_persistence"]
    assert questions["inv-04-access-key-for-another-user"]["answer"] == {
        "principal": persistence["entities"]["actor_arn"],
        "target_user": persistence["entities"]["new_user_name"],
    }
    assert (
        questions["inv-02-stolen-key-objects"]["answer"]["objects_read"]
        == scenarios["stolen_key_exfil"]["facts"]["objects_read"]
    )
    assert isinstance(questions["inv-03-stolen-key-denied"]["answer"]["denied_calls"], list)
    assert (
        questions["inv-20-impossible-travel"]["answer"]["minutes_apart"]
        == scenarios["impossible_travel"]["facts"]["minutes_apart"]
    )


def test_grade_structured_replies(context):
    questions = dict((item["id"], item) for item in load_investigations(context))
    for question in questions.values():
        assert grade(question, dict(question["answer"])) == {
            "correct": True,
            "score": 1.0,
            "matched": list(question["answer"]),
            "missed": [],
        }
        assert grade(question, {})["correct"] is False

    question = questions["inv-04-access-key-for-another-user"]
    reply = dict(question["answer"], principal=question["accept"]["principal"][0].upper())
    assert grade(question, reply)["correct"] is True  # an accepted alternative, any letter case
    reply["target_user"] = "someone-else"
    result = grade(question, reply)
    assert result == {
        "correct": False,
        "score": 0.5,
        "matched": ["principal"],
        "missed": ["target_user"],
    }

    question = questions["inv-03-stolen-key-denied"]
    calls = question["answer"]["denied_calls"]
    assert (
        grade(question, {"denied_calls": list(reversed(calls))})["correct"] is True
    )  # order is free
    assert grade(question, {"denied_calls": calls[:-1]})["correct"] is False

    question = questions["inv-20-impossible-travel"]
    reply = dict(question["answer"], minutes_apart=question["answer"]["minutes_apart"] + 1.0)
    assert grade(question, reply)["correct"] is True  # inside the tolerance
    reply["minutes_apart"] += 5
    assert grade(question, reply)["missed"] == ["minutes_apart"]

    question = questions["inv-08-stop-logging-time"]
    shifted = to_iso(to_epoch(question["answer"]["time"]) + 30)
    assert grade(question, dict(question["answer"], time=shifted))["correct"] is True
    later = to_iso(to_epoch(question["answer"]["time"]) + 600)
    assert grade(question, dict(question["answer"], time=later))["correct"] is False

    question = questions["inv-12-root-login-attempts"]
    assert grade(question, {"failed_attempts": "2", "mfa_used": False})["correct"] is True
    assert grade(question, {"failed_attempts": 3, "mfa_used": "No"})["missed"] == [
        "failed_attempts"
    ]


def test_grade_free_text_replies(context):
    questions = dict((item["id"], item) for item in load_investigations(context))
    question = questions["inv-01-stolen-key-owner"]
    answer = question["answer"]
    text = "The key %s belongs to IAM user %s. It was used from %s, a new address." % (
        answer["access_key_id"],
        answer["user_name"].upper(),
        answer["source_ip"],
    )
    assert grade(question, text)["correct"] is True
    partial = grade(
        question, "It was key %s, used from %s9." % (answer["access_key_id"], answer["source_ip"])
    )
    assert (
        partial["matched"] == ["access_key_id"] and partial["correct"] is False
    )  # a longer address is not a match

    question = questions["inv-02-stolen-key-objects"]
    count = question["answer"]["objects_read"]
    assert grade(
        question, "It read {:,} objects from {}.".format(count, question["answer"]["bucket"])
    )["correct"]
    assert not grade(
        question, "It read %d objects from %s." % (count + 1, question["answer"]["bucket"])
    )["correct"]

    question = questions["inv-08-stop-logging-time"]
    said = to_iso(to_epoch(question["answer"]["time"]) - 20).replace("T", " ").replace("Z", "")
    text = "StopLogging was called at %s UTC from %s." % (said, question["answer"]["source_ip"])
    assert grade(question, text)["correct"] is True

    question = questions["inv-15-secrets-read"]
    assert (
        grade(question, "Secrets read: " + ", ".join(question["answer"]["secrets"]))["correct"]
        is True
    )
    assert grade(question, "Secrets read: " + question["answer"]["secrets"][0])["correct"] is False
