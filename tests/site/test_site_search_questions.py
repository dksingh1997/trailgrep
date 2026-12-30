"""The site search answers a question typed the way it is asked.

The search used to need every typed word at the start of a word of the page, "how", "my"
and "does" included, so "why is my search slow" found one unrelated page and "what happens
when a writer crashes" found none. These tests ask real questions of the index built from
the real `docs/site` and expect the page that answers each among the first three results.
They run the real script under node and are skipped where node is not installed."""

import json
import os
import shutil
import subprocess

import pytest

import site_testlib as lib

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")

SCRIPT = """
const s = require('./site/assets/js/20-search.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = {found: {}, forms: {}, asked: {}};
for (const q of input.queries || []) {
  out.found[q] = s.search(input.index, q, 12).map(r => r.page.u);
}
for (const w of input.words || []) { out.forms[w] = s.forms(w); }
for (const q of input.asked || []) { out.asked[q] = s.asked(q); }
process.stdout.write(JSON.stringify(out));
"""

# A question, and the page that answers it.
FAILED_BEFORE = [
    ("why is my search slow", "docs/query/performance/"),
    ("what happens when a writer crashes", "docs/operations/several-machines/"),
    ("how are users and roles managed", "docs/admin/roles-and-permissions/"),
    ("how to write a detection rule", "docs/detections/writing-rules/"),
    ("send logs from okta", "docs/ingestion/sources/okta-system/"),
    ("how do I ingest cloudtrail logs", "docs/ingestion/sources/aws-cloudtrail/"),
    ("which metrics should I alert on", "docs/operations/metrics/"),
    ("how do I delete old data", "docs/operations/retention-and-deletion/"),
    ("how to upgrade trailgrep", "docs/operations/upgrading/"),
]
RIGHT_BEFORE = [
    ("set up alerts to slack", "docs/detections/sinks/slack/"),
    ("how much does it cost", "docs/operations/usage-and-cost/"),
    ("rotate api keys", "docs/admin/api-keys/"),
    ("legal hold", "docs/admin/data-lifecycle/"),
    ("restore from backup", "docs/operations/backup-and-restore/"),
    ("does it support s3", "docs/ingestion/storage/s3-compatible/"),
]
# Searches for a term, which must keep the answer they had.
TERMS = [
    ("cloudtrail", "docs/siem/aws-siem-cloudtrail/"),
    ("backup", "docs/operations/backup-and-restore/"),
    ("metrics", "docs/operations/metrics/"),
    ("api keys", "docs/admin/api-keys/"),
    ("pricing", "pricing/"),
    ("stats", "docs/query/pipeline/"),
    ("retention", "docs/operations/retention-and-deletion/"),
    ("sigma", "docs/detections/sigma/"),
    ("kafka", "docs/ingestion/streams/kafka/"),
    ("roles", "docs/admin/roles-and-permissions/"),
    ("audit log", "docs/admin/audit/"),
    ("detection rules", "docs/cli/rules/"),
]


def run_node(payload):
    completed = subprocess.run([NODE, "-e", SCRIPT], input=json.dumps(payload),
                               capture_output=True, text=True, timeout=120, cwd=lib.REPO)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


@pytest.fixture(scope="module")
def real_index(tmp_path_factory):
    real = os.path.join(lib.REPO, "docs", "site")
    if not os.path.isdir(real):
        pytest.skip("docs/site has not been written yet")
    built = lib.build(tmp_path_factory.mktemp("real"), real, write=False, allow_broken_links=True)
    return json.loads(built.files["search-index.json"].decode("utf-8"))


@pytest.fixture(scope="module")
def answers(real_index):
    queries = [question for question, _page in FAILED_BEFORE + RIGHT_BEFORE + TERMS]
    queries += ["syntax zzzz", "zzzz", "where", "the", "legal zzzz", "restore backup zzzz",
                "zzzz qqqq backup"]
    return run_node({"index": real_index, "queries": queries})["found"]


@pytest.mark.parametrize("question,page", FAILED_BEFORE)
def test_a_question_finds_the_page_that_answers_it(answers, question, page):
    assert page in answers[question][:3], (question, answers[question][:5])


@pytest.mark.parametrize("question,page", RIGHT_BEFORE)
def test_a_question_that_was_answered_still_is(answers, question, page):
    assert page in answers[question][:3], (question, answers[question][:5])


@pytest.mark.parametrize("term,page", TERMS)
def test_a_search_for_a_term_keeps_its_first_result(answers, term, page):
    assert answers[term][0] == page, (term, answers[term][:5])


def test_a_word_no_page_has_still_finds_nothing(answers):
    assert answers["zzzz"] == []
    assert answers["syntax zzzz"] == [], "both words of a query of two must match"
    assert answers["legal zzzz"] == []
    assert answers["zzzz qqqq backup"] == [], "a query of three may miss one word, not two"


def test_a_query_of_three_words_may_miss_one(answers):
    assert answers["restore backup zzzz"][0] == "docs/operations/backup-and-restore/"


def test_filler_words_alone_are_searched_as_typed(answers):
    assert answers["where"], "`where` is a word of the query language"
    assert answers["the"]


def test_the_words_that_are_searched():
    out = run_node({"asked": ["how do I ingest cloudtrail logs", "where", "What is a segment?",
                              "stats by", "  "]})["asked"]
    assert out["how do I ingest cloudtrail logs"] == ["ingest", "cloudtrail", "logs"]
    assert out["where"] == ["where"]
    assert out["What is a segment?"] == ["segment"]
    assert out["stats by"] == ["stats"]
    assert out["  "] == []


def test_other_forms_of_a_word():
    out = run_node({"words": ["crashes", "stored", "writing", "write", "logs", "policies",
                              "running", "deletion", "access", "status", "syntax", "quer",
                              "useridentity.arn", "s3", "aws", "_type"]})["forms"]
    assert {"crash", "crashed", "crashing"} <= set(out["crashes"])
    assert {"store", "stores", "storing"} <= set(out["stored"])
    assert {"write", "writes"} <= set(out["writing"])
    assert "writing" in out["write"]
    assert out["logs"] == ["log"]
    assert "policy" in out["policies"]
    assert {"run", "runs"} <= set(out["running"])
    assert {"delete", "deleted", "deleting"} <= set(out["deletion"])
    for word in ("access", "status", "syntax", "quer", "useridentity.arn", "s3", "aws", "_type"):
        assert out[word] == [], word
    for word, forms in out.items():
        assert word not in forms and len(forms) == len(set(forms)), word
