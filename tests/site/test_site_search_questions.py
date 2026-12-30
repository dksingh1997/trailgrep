"""The site search answers a question typed the way it is asked.

The search used to need every typed word at the start of a word of the page, "how", "my"
and "does" included, so "why is my search slow" found one unrelated page and "what happens
when a writer crashes" found none. Then it left the question words out and ranked a page
by how many of the other words its title had, and "what is a SIEM" put a guide to SIEM
augmentation before the page "What is SIEM?": of that question only the word "siem" was
left, and forty titles have it.

These tests ask real questions of the index built from the real `docs/site`. A table names
the page a reader wants for each question: it must be the first result, or, where two pages
answer equally well, one of the two that the table names. The questions are then asked in
other words, every page is asked for by its own title, and the search is given queries that
are empty, endless or full of markup. The tests run the real script under node and are
skipped where node is not installed."""

import json
import os
import re
import shutil
import subprocess

import pytest

import site_testlib as lib
from sitegen import search

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")

SCRIPT = """
const s = require('./site/assets/js/20-search.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = {found: Object.create(null), forms: Object.create(null), asked: Object.create(null)};
for (const q of input.queries || []) {
  out.found[q] = s.search(input.index, q, 12).map(r => r.page.u);
}
for (const w of input.words || []) { out.forms[w] = s.forms(w); }
for (const q of input.asked || []) { out.asked[q] = s.asked(q); }
process.stdout.write(JSON.stringify(out));
"""

# The questions of the first table: a question, and the page that answers it, which must be
# among the first three results.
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
# Searches for a term, and the page that must be first. "cloudtrail" used to put an article
# first, "How to investigate S3 downloads with AWS CloudTrail", only because a title that
# few other titles share words with was preferred. The page named "AWS CloudTrail" is the
# one about CloudTrail; the article must stay among the first three.
TERMS = [
    ("cloudtrail", "docs/ingestion/sources/aws-cloudtrail/"),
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

# The second table: a question, and the page that must be the first result. Each answer was
# chosen by reading the pages; a question with no single right page is not in it.
FIRST = [
    ("what is a SIEM", "docs/siem/what-is-siem/"),
    ("what is siem", "docs/siem/what-is-siem/"),
    ("What is SIEM?", "docs/siem/what-is-siem/"),
    ("what is trailgrep", "docs/overview/"),
    ("what is an agentic soc", "docs/siem/agentic-soc/"),
    ("what is ueba", "docs/siem/ueba-in-siem/"),
    ("what is a security data lake", "docs/overview/security-data-lake/"),
    ("what is the chunk engine", "docs/operations/chunk-engine/"),
    ("what is live tail", "docs/query/live-tail/"),
    ("what is a sink", "docs/detections/sinks/"),
    ("what are index profiles", "docs/ingestion/index-profiles/"),
    ("what is the detection engine", "docs/overview/detection-engine/"),
    ("what is a threat model", "docs/operations/threat-model/"),
    ("how do I ingest cloudtrail logs", "docs/ingestion/sources/aws-cloudtrail/"),
    ("how do I delete old data", "docs/operations/retention-and-deletion/"),
    ("how do I rotate an api key", "docs/admin/api-keys/"),
    ("how do I set up single sign-on", "docs/admin/sso/"),
    ("send logs from okta", "docs/ingestion/sources/okta-system/"),
    ("how do I build a dashboard", "docs/dashboards/building/"),
    ("how do I test a rule", "docs/detections/testing-rules/"),
    ("how do I import sigma rules", "docs/detections/sigma/"),
    ("how do I run trailgrep in docker", "docs/getting-started/docker/"),
    ("how do I enable tls", "docs/operations/tls/"),
    ("how do I send alerts to pagerduty", "docs/detections/sinks/pagerduty/"),
    ("set up alerts to slack", "docs/detections/sinks/slack/"),
    ("how do I backfill old logs", "docs/ingestion/backfill/"),
    ("how do I search from the terminal", "docs/cli/search/"),
    ("how do I join two indexes", "docs/query/joins/"),
    ("how do I use regular expressions", "docs/query/regex/"),
    ("how do I deploy with terraform", "docs/getting-started/aws-terraform/"),
    ("how do I use the python sdk", "docs/sdk/"),
    ("how do I connect my first source", "docs/getting-started/first-source/"),
    ("how do I write a compliance pack", "docs/compliance/packs/"),
    ("how do I tune a noisy rule", "docs/detections/tuning-and-exceptions/"),
    ("how do I move to another search engine", "docs/operations/move-engines/"),
    ("how do I run on several machines", "docs/operations/several-machines/"),
    ("how are users and roles managed", "docs/admin/roles-and-permissions/"),
    ("why are queries fast", "docs/overview/fast-queries/"),
    ("what happens when a writer crashes", "docs/operations/several-machines/"),
    ("which metrics should I alert on", "docs/operations/metrics/"),
    ("restore from backup", "docs/operations/backup-and-restore/"),
    ("rotate api keys", "docs/admin/api-keys/"),
    ("siem vs soar", "docs/siem/siem-vs-soar/"),
    ("siem vs edr", "docs/siem/siem-vs-edr-xdr/"),
    ("siem vs log management", "docs/siem/siem-vs-log-management/"),
    ("siem vs security data lake", "docs/siem/siem-vs-security-data-lake/"),
    ("siem vs mdr", "docs/siem/siem-vs-mdr/"),
    ("ocsf vs ecs", "docs/siem/ocsf-vs-ecs/"),
    ("difference between siem and soar", "docs/siem/siem-vs-soar/"),
    ("managed siem vs managed soc", "docs/siem/managed-siem-and-soc/"),
    ("open source siem comparison", "docs/siem/open-source-siem-comparison/"),
    ("siem pricing", "docs/siem/siem-pricing/"),
    ("trailgrep rules backtest", "docs/cli/rules/"),
    ("cloudtrail", "docs/ingestion/sources/aws-cloudtrail/"),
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
    ("glossary", "docs/overview/glossary/"),
    ("mfa", "docs/admin/mfa/"),
    ("sso", "docs/admin/sso/"),
    ("scim", "docs/admin/scim/"),
    ("syslog", "docs/ingestion/forwarders/syslog/"),
    ("okta", "docs/ingestion/sources/okta-system/"),
    ("docker", "docs/getting-started/docker/"),
    ("redaction", "docs/transform/redaction/"),
    ("geoip", "docs/transform/geoip/"),
    ("backfill", "docs/ingestion/backfill/"),
    ("terraform", "docs/getting-started/aws-terraform/"),
    ("opentelemetry", "docs/ingestion/forwarders/opentelemetry/"),
    ("guardduty", "docs/ingestion/sources/aws-guardduty/"),
    ("sysmon", "docs/ingestion/sources/windows-sysmon/"),
    ("upgrading", "docs/operations/upgrading/"),
    ("backups", "docs/operations/backup-and-restore/"),
    ("sinks", "docs/detections/sinks/"),
    ("writing rules", "docs/detections/writing-rules/"),
    ("authenticat", "docs/admin/authentication/"),
    ("glossar", "docs/overview/glossary/"),
    ("limits", "docs/overview/limits/"),
    ("compare trailgrep with a siem", "compare/"),
    ("incident response", "docs/use-cases/incident-response/"),
    # Asked after the ranking was changed, to see what it still got wrong.
    ("sizing", "docs/getting-started/sizing/"),
    ("what is a rule pack", "docs/detections/rule-packs/"),
    ("how do I open a case", "docs/triage/cases/"),
    ("how do I share a dashboard", "docs/dashboards/sharing/"),
    ("playbook actions", "docs/respond/actions/"),
    ("what is the _audit index", "docs/system-indexes/audit/"),
    ("how do I validate my install", "docs/getting-started/validate/"),
    ("how do I load demo data", "docs/getting-started/demo-data/"),
    ("first seen rules", "docs/detections/first-seen-rules/"),
    ("how do I deduplicate alerts", "docs/detections/deduplication/"),
    ("attack coverage", "docs/detections/attack-coverage/"),
    ("how do I format an alert", "docs/detections/alert-formatting/"),
    ("retro hunt", "docs/detections/retro-hunt/"),
    ("what is a retro hunt", "docs/detections/retro-hunt/"),
    ("security hardening", "docs/operations/security-hardening/"),
    ("how do I plan capacity", "docs/operations/capacity-planning/"),
    ("how do I write a plugin", "docs/operations/plugins/"),
    ("what is the mcp server", "docs/ai/mcp/"),
    ("ai analyst", "docs/ai/ai-analyst/"),
    ("how do I create a service account", "docs/admin/service-accounts/"),
    ("how do I store secrets", "docs/admin/secrets/"),
    ("what is data scope", "docs/admin/data-scope/"),
    ("time ranges", "docs/query/time/"),
    ("boolean logic", "docs/query/boolean/"),
    ("aggregation functions", "docs/query/aggregations/"),
    ("cheat sheet", "docs/query/cheat-sheet/"),
    ("cookbook", "docs/query/cookbook/"),
    ("how do I export results", "docs/query/saved-and-jobs/"),
    ("deployment models", "docs/overview/deployment-models/"),
    ("what is the data model", "docs/overview/data-model/"),
    ("aws troubleshooting", "docs/getting-started/aws-troubleshooting/"),
    ("cloudformation", "docs/getting-started/aws-cloudformation/"),
    ("quick start", "docs/getting-started/local-quick-start/"),
    ("transform language", "docs/transform/script-language/"),
    ("how do I promote a rule", "docs/detections/staging-and-promotion/"),
    ("rule health", "docs/detections/rule-health/"),
    ("two-step sign-in", "docs/admin/mfa/"),
    ("how do I set up two-step sign-in", "docs/admin/mfa/"),
    ("scim provisioning", "docs/admin/scim/"),
    ("streaming rules", "docs/detections/streaming-and-scheduled/"),
    ("request limits", "docs/operations/request-limits/"),
    ("openapi", "docs/operations/openapi/"),
    ("how do I filter on a field", "docs/query/fields/"),
    ("how do I search for a phrase", "docs/query/search/"),
    ("alert response times", "docs/detections/alert-response-times/"),
    ("detection recall", "docs/detections/recall/"),
    ("chart types", "docs/dashboards/panels/"),
    ("reverse proxy", "docs/operations/tls/"),
    ("how do I run more than one process", "docs/operations/running-more-than-one/"),
    ("playbooks api", "docs/respond/api/"),
    ("reports api", "docs/reports/api/"),
    ("compliance api", "docs/compliance/api/"),
    ("how do I group alerts", "docs/detections/deduplication/"),
    ("what are rule types", "docs/detections/rule-types/"),
    ("self-monitoring", "docs/operations/health/"),
    ("how do I check past data against my rules", "docs/detections/retro-hunt/"),
    ("scalar functions", "docs/query/functions/"),
    ("subqueries", "docs/query/joins/"),
]

# Two pages answer these equally well, a guide and its reference or a guide and an article
# on the same subject: the first result must be one of the two, and the other must follow
# among the first three.
EITHER = [
    ("siem", ("docs/siem/", "docs/siem/what-is-siem/")),
    ("what is a legal hold", ("docs/admin/data-lifecycle/", "docs/cli/search/")),
    ("what is detection as code",
     ("docs/detections/detection-as-code/", "docs/siem/detection-as-code/")),
    ("detection as code", ("docs/detections/detection-as-code/", "docs/siem/detection-as-code/")),
    ("how do I redact sensitive fields",
     ("docs/transform/redaction/", "docs/siem/sensitive-log-redaction/")),
    ("rule packs", ("docs/detections/rule-packs/", "docs/api/reference/rulepacks/")),
    ("dashboards", ("docs/dashboards/", "docs/api/reference/dashboards/")),
    ("lookup tables", ("docs/transform/lookup-tables/", "docs/api/reference/lookups/")),
    ("scheduled reports", ("docs/reports/", "docs/api/reference/reports/")),
    ("migrate splunk searches", ("docs/query/migrating/", "docs/siem/splunk-search-migration/")),
    ("threat hunting", ("docs/use-cases/threat-hunting/", "docs/siem/threat-hunting-with-siem/")),
    ("trailgrep engine repair", ("docs/cli/server/", "docs/cli/reference/")),
    ("trailgrep doctor", ("docs/cli/server/", "docs/cli/reference/")),
    ("how to upgrade trailgrep",
     ("docs/operations/upgrading/", "docs/getting-started/upgrade-and-backup/")),
    ("upgrade", ("docs/operations/upgrading/", "docs/getting-started/upgrade-and-backup/")),
    ("how to write a detection rule", ("docs/detections/writing-rules/", "docs/cli/rules/")),
    ("threat intelligence",
     ("docs/transform/threat-intelligence/", "docs/siem/threat-intelligence-integration/")),
    ("what are entities", ("docs/triage/entities/", "docs/api/reference/entities/")),
]

# The name of an error, a setting, a variable or a metric, and a page that defines it. The
# index holds the words of a page, not which page defines a name, so every page that writes
# the name is a result of equal rank: the defining page must be among the first three.
NAMES = [
    ("job_elsewhere", "docs/query/errors/"),
    ("scope_conflict", "docs/query/errors/"),
    ("csrf_failed", "docs/api/errors/"),
    ("search_max_concurrent", "docs/operations/configuration/"),
    ("TRAILGREP_CHUNK_UNACKED_SECONDS", "docs/operations/chunk-engine/"),
    ("TRAILGREP_CHUNK_RECEIPTS", "docs/operations/chunk-engine/"),
    ("trailgrep_writer_unsettled_publication_seconds", "docs/operations/metrics/"),
]

# The title of this page is the question itself, so its question words are not filler:
# without them the question is the one word "siem", which the hub of the guides answers.
THE_TITLE_IS_THE_QUESTION = ("what is a SIEM", "what is siem", "What is SIEM?")

EMPTY = ["", "   ", "?", "...", "\t\n", "!?", "-"]
ONLY_FILLER = ["how do I", "what is the", "of the", "where", "the"]
AWKWARD = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", ".*", "c.*trail",
           "cloudtrail)", "(cloudtrail", "\"cloudtrail\"", "CloudTrail?!", "back\\slash", "\\",
           "[a-z]+", "^$", "a&b", "%00", "100%", "'; drop table pages; --", "{{7*7}}", "${x}",
           "constructor", "__proto__", "hasOwnProperty", "toString", "\u00fcn\u00efc\u00f6d\u00e9",
           "\u0000", "\u65e5\u5fd7", "a/b/c", "useridentity.arn", "s3://bucket/key"]


def run_node(payload, script=SCRIPT):
    # The limit is only there to end a search that never returns: some calls ask many
    # hundred questions, which takes seconds, and much longer on a machine that is busy.
    completed = subprocess.run([NODE, "-e", script], input=json.dumps(payload),
                               capture_output=True, text=True, timeout=600, cwd=lib.REPO)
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
    queries = [question for question, _page in
               FAILED_BEFORE + RIGHT_BEFORE + TERMS + FIRST + EITHER + NAMES]
    queries += ["syntax zzzz", "zzzz", "legal zzzz", "restore backup zzzz", "zzzz qqqq backup"]
    queries += EMPTY + ONLY_FILLER + AWKWARD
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


def test_the_article_on_cloudtrail_follows_the_page_named_for_it(answers):
    assert "docs/siem/aws-siem-cloudtrail/" in answers["cloudtrail"][:3], answers["cloudtrail"][:5]


@pytest.mark.parametrize("question,page", FIRST)
def test_the_page_a_reader_wants_is_the_first_result(answers, question, page):
    assert answers[question][:1] == [page], (question, answers[question][:5])


@pytest.mark.parametrize("question,pages", EITHER)
def test_one_of_two_pages_that_answer_equally_well_is_first(answers, question, pages):
    assert answers[question][:1] and answers[question][0] in pages, (question, answers[question][:5])
    assert set(pages) <= set(answers[question][:3]), (question, answers[question][:5])


@pytest.mark.parametrize("name,page", NAMES)
def test_a_name_finds_the_page_that_defines_it(answers, name, page):
    assert page in answers[name][:3], (name, answers[name][:5])


def test_the_table_has_sixty_questions_and_none_twice():
    strict = [question for question, _page in FIRST + EITHER]
    assert len(strict) >= 60, len(strict)
    assert len(set(question.lower() for question in strict)) == len(strict)
    kinds = {"what is": 0, "how do i": 0, " vs ": 0}
    for question in strict:
        for kind in kinds:
            kinds[kind] += kind in question.lower()
    assert kinds["what is"] >= 10 and kinds["how do i"] >= 20 and kinds[" vs "] >= 5, kinds
    assert sum(" " not in question for question in strict) >= 20, "questions of one word"


def other_ways(question, words):
    """The same question with other question words around it, by the name of each way."""
    bare = " ".join(words)
    return {"only the words": bare, "in capitals": question.upper(),
            "how do I": "how do I %s?" % bare, "what is": "what is %s" % bare,
            "can you tell me": "can you tell me about %s" % bare,
            "where can I find": "Where can I find %s?" % bare,
            "please show me": "please show me the %s" % bare}


def test_a_question_asked_in_other_words_has_the_same_answer(real_index):
    table = [(question, (page,)) for question, page in FIRST
             if question not in THE_TITLE_IS_THE_QUESTION] + EITHER
    asked = run_node({"asked": [question for question, _pages in table]})["asked"]
    ways = {question: other_ways(question, asked[question]) for question, _pages in table}
    queries = sorted(set(query for each in ways.values() for query in each.values()))
    found = run_node({"index": real_index, "queries": queries})["found"]
    wrong = [(question, way, query, found[query][:2])
             for question, pages in table for way, query in sorted(ways[question].items())
             if found[query][:1] == [] or found[query][0] not in pages]
    assert wrong == [], wrong
    assert len(queries) > 500, "the table is asked in several hundred ways"


def test_the_words_in_another_order_keep_the_answer_among_the_first_three(real_index):
    """The order of the words counts, a title that has them as they were typed comes first,
    but it does not decide alone: the answer stays among the first three results, and it
    stays first for nine questions in ten. "key api rotate" is one of the others: without
    the words "api keys" in their order, a page with a heading on rotating comes first."""
    table = [(question, (page,)) for question, page in FIRST
             if question not in THE_TITLE_IS_THE_QUESTION] + EITHER
    asked = run_node({"asked": [question for question, _pages in table]})["asked"]
    orders = {}
    for question, _pages in table:
        words = asked[question]
        if len(words) > 1:
            orders[question] = [" ".join(reversed(words)), " ".join(words[1:] + words[:1])]
    queries = sorted(set(query for each in orders.values() for query in each))
    found = run_node({"index": real_index, "queries": queries})["found"]
    wrong = [(question, query, found[query][:3]) for question, pages in table
             for query in orders.get(question, []) if not set(pages) & set(found[query][:3])]
    assert wrong == [], wrong
    first = sum(found[query][0] in pages for question, pages in table
                for query in orders.get(question, []))
    total = sum(len(each) for each in orders.values())
    assert total > 100 and first * 10 >= total * 9, (first, total)


def other_number(word):
    """The plural of a singular word and the singular of a plural one, None for a word
    whose other number is not made with an "s": "status", "analysis", "proxy", "openapi"."""
    if not re.match(r"^[a-z]{4,}$", word):
        return None
    if word.endswith("s"):
        return None if word.endswith(("ss", "us", "is")) else word[:-1]
    return None if word.endswith(("x", "y", "h", "z", "i")) else word + "s"


def test_one_or_many_of_the_last_word_has_the_same_answer(real_index):
    """"sink" and "sinks", "api key" and "api keys". Only a word that the title of the answer
    has is changed: "stats" is the name of a command, and "stat" is another word."""
    titles = {page["u"]: set(re.findall(r"[a-z0-9]+", page["t"].lower()))
              for page in real_index["pages"]}
    table = [(question, (page,)) for question, page in FIRST
             if question not in THE_TITLE_IS_THE_QUESTION] + EITHER
    asked = run_node({"asked": [question for question, _pages in table]})["asked"]
    changed = {}
    for question, pages in table:
        words = asked[question]
        other = other_number(words[-1])
        if other and {words[-1], other} & titles[pages[0]]:
            changed[question] = " ".join(words[:-1] + [other])
    found = run_node({"index": real_index, "queries": sorted(set(changed.values()))})["found"]
    wrong = [(question, changed[question], found[changed[question]][:2])
             for question, pages in table if question in changed
             and (found[changed[question]][:1] == [] or found[changed[question]][0] not in pages)]
    assert wrong == [], wrong
    assert len(changed) >= 40, len(changed)


def test_every_page_is_the_first_answer_to_its_own_title(real_index):
    """Typed in plain words, without the punctuation, and typed as a question."""
    count = {}
    for page in real_index["pages"]:
        count[page["t"].lower()] = count.get(page["t"].lower(), 0) + 1
    plain = {page["u"]: " ".join(re.findall(r"[a-z0-9]+", page["t"].lower()))
             for page in real_index["pages"] if count[page["t"].lower()] == 1}
    assert len(plain) > 300
    queries = sorted(set(plain.values()) | set("how do I %s?" % title for title in plain.values()))
    found = run_node({"index": real_index, "queries": queries})["found"]
    wrong = [(query, found[query][:2]) for address, title in sorted(plain.items())
             for query in (title, "how do I %s?" % title) if found[query][:1] != [address]]
    assert wrong == [], wrong[:10]


def test_a_word_no_page_has_still_finds_nothing(answers):
    assert answers["zzzz"] == []
    assert answers["syntax zzzz"] == [], "both words of a query of two must match"
    assert answers["legal zzzz"] == []
    assert answers["zzzz qqqq backup"] == [], "a query of three may miss one word, not two"


def test_a_query_of_three_words_may_miss_one(answers):
    assert answers["restore backup zzzz"][0] == "docs/operations/backup-and-restore/"


def test_an_empty_query_finds_nothing(answers):
    for query in EMPTY:
        assert answers[query] == [], repr(query)


def test_filler_words_alone_are_searched_as_typed(answers):
    assert answers["where"], "`where` is a word of the query language"
    assert answers["the"]
    for query in ONLY_FILLER:
        assert 0 < len(answers[query]) <= 12, query


def test_characters_that_mean_something_elsewhere_are_only_text(answers):
    for query in AWKWARD:
        assert isinstance(answers[query], list) and len(answers[query]) <= 12, repr(query)
    assert answers["<script>alert(1)</script>"] == []
    assert answers[".*"] == [] and answers["^$"] == [] and answers["\\"] == []
    assert answers["c.*trail"] == [], "not a regular expression"
    for query in ("cloudtrail)", "(cloudtrail", "\"cloudtrail\"", "CloudTrail?!"):
        assert answers[query] == answers["cloudtrail"], query
    assert answers["useridentity.arn"], "a dotted name is a word"


def test_the_words_that_are_searched():
    out = run_node({"asked": ["how do I ingest cloudtrail logs", "where", "What is a segment?",
                              "stats by", "  ", "where can I find the legal hold",
                              "please show me the metrics", "difference between siem and soar",
                              "constructor injection", "__proto__ hold"]})["asked"]
    assert out["how do I ingest cloudtrail logs"] == ["ingest", "cloudtrail", "logs"]
    assert out["where"] == ["where"]
    assert out["What is a segment?"] == ["segment"]
    assert out["stats by"] == ["stats"]
    assert out["  "] == []
    assert out["where can I find the legal hold"] == ["legal", "hold"]
    assert out["please show me the metrics"] == ["metrics"]
    assert out["difference between siem and soar"] == ["siem", "soar"]
    assert out["constructor injection"] == ["constructor", "injection"], "a word like any other"
    assert out["__proto__ hold"] == ["__proto__", "hold"]


def test_other_forms_of_a_word():
    out = run_node({"words": ["crashes", "stored", "writing", "write", "logs", "policies",
                              "running", "deletion", "access", "status", "syntax", "quer",
                              "useridentity.arn", "s3", "aws", "_type", "tune", "tuning", "size",
                              "string"]})["forms"]
    assert {"crash", "crashed", "crashing"} <= set(out["crashes"])
    assert {"store", "stores", "storing"} <= set(out["stored"])
    assert {"write", "writes"} <= set(out["writing"])
    assert "writing" in out["write"]
    assert out["logs"] == ["log"]
    assert "policy" in out["policies"]
    assert {"run", "runs"} <= set(out["running"])
    assert {"delete", "deleted", "deleting"} <= set(out["deletion"])
    assert out["tune"] == ["tuning"] and out["size"] == ["sizing"], "a short word and its -ing form"
    assert {"tune", "tuned"} <= set(out["tuning"])
    for word in ("access", "status", "syntax", "quer", "useridentity.arn", "s3", "aws", "_type",
                 "string"):
        assert out[word] == [], word
    for word, forms in out.items():
        assert word not in forms and len(forms) == len(set(forms)), word


def test_a_very_long_query_is_searched_by_its_first_words(real_index):
    """Every searched word costs a pass over every page, so a page of text pasted into the
    box is searched by its first twelve words: what follows them changes nothing."""
    page = next(page for page in real_index["pages"] if page["u"] == "docs/operations/metrics/")
    words = [word for word in page["x"].split() if re.match(r"^[a-z]{6,}$", word)]
    assert len(words) > 300
    twelve = " ".join(words[:12])
    pasted = " ".join(words)
    other = twelve + " " + " ".join("zzzz%d" % number for number in range(5000))
    endless = "a" * 50000
    repeated = " ".join(["logs"] * 5000)
    found = run_node({"index": real_index,
                      "queries": [twelve, pasted, other, endless, repeated, "logs"]})["found"]
    assert "docs/operations/metrics/" in found[twelve]
    assert found[pasted] == found[twelve] and found[other] == found[twelve]
    assert found[endless] == []
    assert len(found[repeated]) == 12 and found[repeated][0] == found["logs"][0]


RENDER_SCRIPT = """
const s = require('./site/assets/js/20-search.js');
const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const made = [];
function node(tag) {
  let text = '';
  const self = {tag: tag, children: [], listeners: {}, className: '', href: '', attrs: {},
    classList: {toggle() {}}, scrollIntoView() {}, focus() {}, select() {},
    addEventListener(name, listener) { self.listeners[name] = listener; },
    appendChild(child) { self.children.push(child); return child; },
    getAttribute(name) { return self.attrs[name] || null; },
    querySelectorAll(wanted) {
      const out = [];
      (function walk(parent) {
        (parent.children || []).forEach(child => {
          if (child.tag === wanted) { out.push(child); }
          walk(child);
        });
      })(self);
      return out;
    }};
  Object.defineProperty(self, 'textContent', {
    get() { return text; }, set(value) { text = String(value); self.children = []; }});
  return self;
}
const dialog = node('dialog');
dialog.open = false;
dialog.showModal = () => { dialog.open = true; };
dialog.close = () => { dialog.open = false; };
const box = node('input');
box.value = '';
const list = node('ul'), status = node('p'), button = node('button'), html = node('html');
html.attrs = {'data-root': '/', 'data-search-index': 'search-index.json'};
const doc = {documentElement: html,
  getElementById(id) {
    return {'search-dialog': dialog, 'search-input': box, 'search-results': list,
            'search-status': status}[id] || null;
  },
  querySelectorAll() { return [button]; },
  createElement(tag) { made.push(tag); return node(tag); },
  createTextNode(value) { return {tag: '#text', text: String(value)}; },
  addEventListener() {}};
globalThis.__searchIndex = input.index;
s.init(doc);
button.listeners.click();
setTimeout(() => {
  const out = {};
  for (const query of input.queries) {
    box.value = query;
    box.listeners.input();
    out[query] = {status: status.textContent, links: list.querySelectorAll('a').map(link => ({
      href: link.href, title: link.children[0].textContent,
      section: link.children[1].children[0].textContent,
      detail: link.children[1].children.slice(1).map(child => child.text).join('')}))};
  }
  process.stdout.write(JSON.stringify({made: made, shown: out}));
}, 0);
"""


def test_results_are_written_as_text_and_never_as_markup():
    """A title, a section, a heading or a description that looks like markup is shown as the
    characters it is: the page makes its own elements and puts the text into them."""
    title = "<img src=x onerror=\"alert(1)\">Alerts & <b>rules</b>"
    section = "<i>Guides</i>"
    description = "<script>alert(2)</script> about \"alerts\" & more"
    heading = "<a href=\"javascript:alert(3)\">Alert</a> sinks"
    index = {"v": 1, "pages": [
        {"u": "docs/alerts/", "t": title, "s": section, "d": description, "h": [], "x": ""},
        {"u": "docs/other/", "t": "Other", "s": section, "d": "Nothing here.",
         "h": [[heading, "alert-sinks"]], "x": ""}]}
    out = run_node({"index": index, "queries": ["alert", "<script>", "zzzz"]}, RENDER_SCRIPT)
    assert set(out["made"]) == {"li", "a", "span"}, "only the elements of a result are made"
    shown = out["shown"]["alert"]
    assert shown["status"] == "2 results"
    first, second = shown["links"]
    assert first == {"href": "/docs/alerts/", "title": title, "section": section,
                     "detail": " \u00b7 " + description}
    assert second == {"href": "/docs/other/#alert-sinks", "title": "Other", "section": section,
                      "detail": " \u00b7 " + heading}
    assert out["shown"]["zzzz"] == {"status": "No pages match.", "links": []}
    assert out["shown"]["<script>"]["links"][0]["title"] == title, "the query is only searched"
    script = os.path.join(lib.REPO, "site", "assets", "js", "20-search.js")
    with open(script, encoding="utf-8") as handle:
        source = handle.read()
    for writer in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                   "new Function", "RegExp("):
        assert writer not in source, writer


def test_a_long_name_is_indexed_whole():
    """A metric or a setting is searched by its whole name, and some names are long."""
    name = "trailgrep_writer_unsettled_publication_seconds"
    assert len(name) > 40
    assert search.words("the metric %s counts" % name)[:3] == ["metric", name, "trailgrep"]
    longest = "x" * search.MAX_WORD_LENGTH
    assert search.words(longest) == [longest]
    assert search.words(longest + "x") == [], "a longer run of characters is no name"
    assert search.words("first/" + longest + "x") == ["first"], "its parts are still words"
    assert search.MAX_WORD_LENGTH >= 64, "the longest names of the site are about 60 characters"
    many = " ".join("word%d" % number for number in range(search.MAX_WORDS + 50))
    assert len(search.words(many)) == search.MAX_WORDS
    assert len(search.words(many, 10)) == 10


def test_no_page_of_the_site_loses_words_to_the_cap(real_index):
    """A page that reached the cap would have words that cannot be found. The body words of
    an entry leave out those of the title, the headings and the description, so a page is
    below the cap when both counts together are."""
    for page in real_index["pages"]:
        named = " ".join([page["t"], page["d"]] + [heading[0] for heading in page["h"]])
        count = len(page["x"].split()) + len(search.words(named, 100000))
        assert count < search.MAX_WORDS, (page["u"], count)
