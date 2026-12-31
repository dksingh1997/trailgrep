"""The cloud verifier only emits aggregate evidence from client and audit logs."""

import json

import pytest

from bench.harness import cloud_check


def _save(path, data):
    path.write_text(json.dumps(data))
    return path


def _log(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return path


def _query(at, query="count", client="private-client", **values):
    n = {"word": 4, "id": 1, "denied": 3, "fresh:denied": 3, "name:Other": 6}.get(query, 10)
    record = dict(at=at, seconds=0.25, query=query, client=client, matched=n,
                  rows=1, exact=True, partial=False)
    if query in ("word", "id"):
        record.update(rows=n, fingerprint="1234567890abcdef")
        if query == "id":
            record["id_matches"] = True
    elif query.endswith("group"):
        record.update(groups=[["Other", 6], ["CreateKeyPair", 4]], rows=2)
    else:
        record["n"] = n
    record.update(values)
    return record


def _rows():
    rows = [_query(at, n=at // 10, matched=at // 10) for at in (60, 75, 90)]
    cycle = ["count", "denied", "fresh:denied", "word", "id", "group", "fresh:group", "name:Other"]
    return rows + [_query(101 + i, q) for i, q in enumerate(cycle * 2)]


@pytest.fixture
def case(tmp_path):
    oracle = tmp_path / "oracle"
    oracle.mkdir()
    _save(oracle / "manifest.json",
          dict(fields=list(cloud_check.fleet.FIELDS), files=[["file", 10, 1, "digest"]],
               rows=10, names={"Other": 6, "CreateKeyPair": 4}, denied=3))
    audit = _save(tmp_path / "audit.json",
                  dict(expected=10, events=10, missing=0, extra=0, changed=0, found_by_id=2,
                       segments=1, seconds=1))
    return dict(oracle=oracle, logs=[_log(tmp_path / "one", _rows())], complete=100,
                audit=audit, failures=[(70, 80), (105, 110)])


def test_multiple_clients_and_faults_with_actual_observation_windows(case, tmp_path, capsys):
    logs = case["logs"] + [_log(tmp_path / "two", [dict(r, client="second") for r in _rows()])]
    out = tmp_path / "verdict.json"
    assert cloud_check.main(["--oracle", str(case["oracle"]), "--logs", *map(str, logs),
                             "--complete", "100", "--audit", str(case["audit"]),
                             "--failure", "70", "80", "--failure", "105", "110",
                             "--out", str(out)]) == 0
    rendered = capsys.readouterr().out
    assert rendered == out.read_text()
    for text in ("private-client", "second\"", str(tmp_path), "Other", "1234567890abcdef"):
        assert text not in rendered
    result = json.loads(rendered)
    assert result["passed"] and result["counts"]["ok"] == 38
    assert result["overall"]["qps"] == round(38 / 56.25, 4)
    assert all(result["overall"][f"p{p}_ms"] == 250 for p in (50, 95, 99))
    assert len(result["failures"]) == 2
    assert result["failures"][0]["before"] == 2 and result["failures"][0]["qps"] == 0.2
    assert [c["convergence_seconds"] for c in result["clients"]] == [1.25, 1.25]


@pytest.mark.parametrize("at,change,verdict", [
    (60, {"error": "sensitive error text"}, "error"),
    (75, {"partial": True}, "partial"),
    (75, {"exact": False}, "inexact"),
    (75, {"partial": None}, "unverified"),
    (90, {"exact": None}, "unverified"),
    (90, {"n": 1, "matched": 1}, "wrong"),
    (90, {"n": 11, "matched": 11}, "wrong"),
    (90, {"query": "not-a-probe"}, "unverified"),
    (101, {"n": 9, "matched": 9}, "stale"),
    (102, {"n": None}, "unverified"),
    (103, {"n": 2, "matched": 2}, "wrong"),
    (104, {"rows": 0}, "wrong"),
    (105, {"matched": 0, "rows": 0}, "wrong"),
    (106, {"groups": [["Other", 7], ["CreateKeyPair", 3]]}, "wrong"),
    (107, {"groups": None}, "unverified"),
    (108, {"matched": 7, "n": 7}, "wrong"),
    (112, {"fingerprint": "abcdef1234567890"}, "wrong"),
    (113, {"fingerprint": ""}, "unverified"),
])
def test_per_answer_verification_is_stricter_than_ingest_coverage(case, at, change, verdict):
    rows = _rows()
    next(r for r in rows if r["at"] == at).update(change)
    _log(case["logs"][0], rows)
    result = cloud_check.check(**case)
    assert not result["passed"] and result["counts"][verdict] >= 1
    assert "sensitive" not in json.dumps(result)


@pytest.mark.parametrize("key,value", [("extra", 1), ("missing", 1), ("changed", 1),
                                       ("events", 9), ("expected", 9), ("missing", False),
                                       ("segments", 0), ("found_by_id", None), ("rc", 1)])
def test_audit_is_mandatory_and_matches_oracle(case, key, value, tmp_path):
    case["logs"].append(_log(tmp_path / "two", [dict(r, client="second") for r in _rows()]))
    assert cloud_check.check(**case)["passed"]
    _save(case["audit"], dict(json.loads(case["audit"].read_text()), **{key: value}))
    verdict = cloud_check.check(**case)
    assert not verdict["passed"] and not verdict["audit_passed"]
    assert any("event audit" in reason for reason in verdict["hard_failures"])


@pytest.mark.parametrize("fault", [(58, 61), (63, 67), (114, 120), (80, 70), (70, float("nan"))])
def test_every_client_must_answer_before_during_and_after_each_fault(case, fault, tmp_path):
    case["logs"].append(_log(tmp_path / "two", [dict(r, client="second") for r in _rows()]))
    assert cloud_check.check(**case)["passed"]
    case["failures"].append(fault)
    assert not cloud_check.check(**case)["passed"]


def test_missing_evidence_and_mixed_logs_are_never_skipped(case):
    path = case["logs"][0]
    for rows in ([], _rows()[:-6], _rows()[3:], [_query(50), _query(90, client="other")],
                 list(reversed(_rows())), [dict(row, at=row["at"] + 90) if row["at"] > 100
                                           else row for row in _rows()]):
        _log(path, rows)
        assert not cloud_check.check(**case)["passed"]
    _log(path, _rows())
    case["logs"].append(path)
    assert not cloud_check.check(**case)["passed"]
    case["logs"].pop()
    with path.open("a") as output:
        output.write('{"client":"sensitive","incomplete":')
    verdict = cloud_check.check(**case)
    assert not verdict["passed"] and "sensitive" not in json.dumps(verdict)


def test_missing_oracle_and_unverifiable_word_query_fail_closed(case):
    manifest = case["oracle"] / "manifest.json"
    _save(manifest, dict(json.loads(manifest.read_text()), names={"Other": 6}))
    assert not cloud_check.check(**case)["passed"]
    manifest.unlink()
    assert not cloud_check.check(**case)["passed"]

def test_two_clients_and_a_failure_window_are_mandatory(case, tmp_path):
    result = cloud_check.check(**case)
    assert not result["passed"] and "two independent" in str(result["hard_failures"])
    case["logs"].append(_log(tmp_path / "second", [dict(row, client="two") for row in _rows()]))
    assert cloud_check.check(**case)["passed"]
    case["failures"] = []
    result = cloud_check.check(**case)
    assert not result["passed"] and "failure interval" in str(result["hard_failures"])


@pytest.mark.parametrize("client", [0, 1])
@pytest.mark.parametrize("change,verdict", [
    ({"error": "sensitive error text"}, "error"),
    ({"partial": True}, "partial"),
    ({"exact": False}, "inexact"),
    ({"exact": None}, "unverified"),
    ({"n": 1, "matched": 1}, "wrong"),
])
def test_one_answer_that_was_not_verified_fails_a_run_that_lacks_nothing_else(
        case, tmp_path, change, verdict, client):
    """Two clients answer before, during and after each fault and the audit is clean. One answer of
    one of them, given between the faults, is all that is wrong, and that alone fails the run."""
    answers = [_rows(), [dict(row, client="second") for row in _rows()]]
    paths = [case["logs"][0], tmp_path / "two"]
    case["logs"] = [_log(path, rows) for path, rows in zip(paths, answers)]
    whole = cloud_check.check(**case)
    assert whole["passed"] and whole["hard_failures"] == [] and whole["counts"]["ok"] == 38

    next(row for row in answers[client] if row["at"] == 90).update(change)
    _log(paths[client], answers[client])
    result = cloud_check.check(**case)
    assert result["hard_failures"] == ["one or more searches failed verification"]
    assert not result["passed"]
    assert result["counts"][verdict] == 1 and result["counts"]["ok"] == 37
    assert "sensitive" not in json.dumps(result)
