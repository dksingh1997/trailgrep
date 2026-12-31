"""Engine filter compiler: one test per row of the table in docs/spec/query-language.md
section 6, the invariant (exact means equal, inexact means superset), and a differential
property test against the predicate on a seeded corpus.

`make_corpus`, `random_filters` and `check_filter` are also used by test_query_execute.py
and test_query_engine_live.py.
"""

import random

import pytest

from trailgrep.engine import PROFILES
from trailgrep.engine.fake import FakeEngine, stored_event
from trailgrep.query import QueryError, ast
from trailgrep.query import enginefilter as compiler_module
from trailgrep.query.enginefilter import EngineFilter

T, V = ast.Term, ast.Value


class AnyKinds(object):
    """Field kinds for tests that are not about them: every field may hold these kinds."""

    def __init__(self, *kinds):
        self.kinds = frozenset(kinds)

    def get(self, name, default=None):
        return self.kinds


#: What the tests of the table assume: text and whole numbers anywhere. A field that may
#: hold a float, a boolean or a timestamp makes more terms inexact; tests of those say so.
NO_DATES = AnyKinds("text", "int")
WITH_FLOATS = AnyKinds("text", "int", "float")
WITH_BOOLS = AnyKinds("text", "int", "float", "bool")
#: Ask the engine, as `execute` does.
FROM_ENGINE = "engine"


def compile_engine_filter(node, caps=None, kinds=NO_DATES, values=None, cheap=False):
    """The compiler, with `NO_DATES` unless a test says which kinds the fields hold
    (`kinds=None`: not known)."""
    return compiler_module.compile_engine_filter(node, caps, kinds, values, cheap)


# --------------------------------------------------------------------------- seeded corpus

EVENT_NAMES = ["CreateAccessKey", "GetObject", "ConsoleLogin", "PutBucketPolicy", "DeleteObject",
               "AssumeRole", "ListBuckets", "user.session.start", "user.mfa.factor.deactivate",
               "repo.create", "org.add_member"]
TYPES = ["aws:cloudtrail", "okta:system", "github:audit", "custom:json"]
USERS = ["alice", "Bob", "carol.d", "deploy_bot", "dave-admin", "Erin", "svc-backup", "root"]
AGENTS = ["aws-cli/2.0.1 Python/3.11", "aws-cli/2.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X)",
          "Boto3/1.34.0 Python/3.9.6 Darwin/24.6", "curl/8.4.0", "Terraform/1.6.2 (+https://www.terraform.io)",
          "okta-sdk-python/2.9", "GitHub-Hookshot/abc123"]
BUCKETS = ["prod-billing", "billing-exports", "dev-scratch", "logs-archive-2026", "Prod_Data"]
NOTES = ["numbers 185 and 220 and 101 and 4 appear apart", "Access Denied for user", "retry #3 (timeout)",
         "café déjà-vu", "Größe überschritten", "ok", "---", "path=/var/log/auth.log; rc=1",
         "user alice@example.com signed in", "TRUE story"]
ERRORS = ["AccessDenied", "NoSuchBucket", "Throttling", "access_denied"]
LONG_TOKEN = "Z" * 300

#: Fields the random filters use, with what the generator may do with them.
TEXT_FIELDS = ["eventName", "userAgent", "userIdentity.userName", "userIdentity.arn",
               "requestParameters.bucketName", "requestParameters.key", "resources.ARN",
               "resources.type", "tags", "note", "errorCode", "labels.env", "mixed"]
INT_FIELDS = ["status", "bytes", "delta", "requestParameters.maxResults", "mixed"]
FLOAT_FIELDS = ["latency"]
IP_FIELDS = ["sourceIPAddress", "client.ipAddress"]


def _ip(rng):
    kind = rng.random()
    if kind < 0.35:
        return "198.51.100.%d" % rng.randrange(1, 255)
    if kind < 0.6:
        return "203.0.113.%d" % rng.randrange(1, 255)
    if kind < 0.85:
        return "10.%d.%d.%d" % (rng.randrange(0, 4), rng.randrange(0, 256), rng.randrange(1, 255))
    if kind < 0.93:
        return "2001:db8::%x" % rng.randrange(1, 4000)
    return rng.choice(["s3.amazonaws.com", "cloudtrail.amazonaws.com"])


def make_corpus(count=2000, seed=20261224):
    """Synthetic events: nested objects, arrays, numbers, mixed case, punctuation, IPs."""
    rng = random.Random(seed)
    events = []
    base_ms = 1797760800000  # 2026-12-20T10:00:00Z
    for i in range(count):
        # About one event in six shares its timestamp with the one before it.
        if i and rng.random() < 0.17:
            ms = events[-1]["_ms"]
        else:
            ms = base_ms + i * 1700 + rng.randrange(0, 900)
        user = rng.choice(USERS)
        event = {
            "_ms": ms,
            "_id": "e%05d" % i,
            "_type": rng.choice(TYPES),
            "_file": "logs/2026/12/20/part-%03d.json.gz" % (i // 100),
            "eventName": rng.choice(EVENT_NAMES),
            "sourceIPAddress": _ip(rng),
            "userAgent": rng.choice(AGENTS),
            "userIdentity": {"type": rng.choice(["IAMUser", "AssumedRole", "Root"]),
                             "userName": user,
                             "arn": "arn:aws:iam::111122223333:user/%s" % user.lower(),
                             "accountId": "111122223333"},
            "bytes": rng.choice([0, 512, 1024, 1048576, rng.randrange(1, 100000)]),
            "latency": rng.choice([0.25, 1.5, 12.5, 3.75, 120.125, 7.5]),
            "readOnly": rng.random() < 0.5,
        }
        if rng.random() < 0.8:
            event["status"] = rng.choice([200, 200, 201, 403, 404, 500, 503])
        if rng.random() < 0.5:
            event["delta"] = rng.choice([-5, -1, 0, 1, 5, 50, -50])
        if rng.random() < 0.6:
            event["requestParameters"] = {"bucketName": rng.choice(BUCKETS),
                                          "key": "2026/12/%s.csv" % rng.choice(["invoice", "report-7", "a_b"]),
                                          "maxResults": rng.choice([10, 100, 1000])}
        if rng.random() < 0.5:
            event["resources"] = [
                {"ARN": "arn:aws:s3:::%s%s" % (rng.choice(BUCKETS), rng.choice(["", "/a.csv", "/x/y.json"])),
                 "type": rng.choice(["AWS::S3::Bucket", "AWS::S3::Object"])}
                for _ in range(rng.randrange(1, 4))]
        if rng.random() < 0.4:
            event["tags"] = rng.sample(["prod", "PCI", "team:sec", "cost-center=42", "tmp"], rng.randrange(1, 4))
        if rng.random() < 0.5:
            event["note"] = rng.choice(NOTES)
        if rng.random() < 0.3:
            event["errorCode"] = rng.choice(ERRORS)
        if rng.random() < 0.3:
            event["client"] = {"ipAddress": _ip(rng), "device": None}
        if rng.random() < 0.3:
            event["labels.env"] = rng.choice(["prod", "Staging", "dev-1"])
        if rng.random() < 0.3:
            # The same path holds text in some events and numbers in others.
            event["mixed"] = rng.choice(["200", 200, "abc", 7, "7", "x-200-y"])
        if rng.random() < 0.02:
            event["blob"] = "head %s tail" % LONG_TOKEN
        events.append(event)
    for event in events:
        ms = event.pop("_ms")
        event["_time"] = "2026-12-20T%02d:%02d:%02d.%03dZ" % (
            10 + (ms - base_ms) // 3600000, (ms - base_ms) // 60000 % 60, ms // 1000 % 60, ms % 1000)
    return events


def _leaves(event, path):
    from trailgrep.core.flatten import flatten
    return flatten(event).get(path, [])


def _pick_leaf(rng, events, path):
    for _ in range(50):
        leaves = _leaves(rng.choice(events), path)
        if leaves:
            return rng.choice(leaves)
    return None


def _recase(rng, text):
    roll = rng.random()
    return text.upper() if roll < 0.2 else text.lower() if roll < 0.4 else text


def _tokens(text):
    import re
    return re.findall(r"[^\W_]+", text)


def _leaf_term(rng, events):
    """One random leaf term built from values that occur in the corpus."""
    roll = rng.random()
    if roll < 0.10:  # bare term
        leaf = _pick_leaf(rng, events, rng.choice(TEXT_FIELDS + IP_FIELDS))
        tokens = _tokens(str(leaf)) if leaf is not None else []
        if not tokens:
            return T(None, ":", V("alice"))
        start = rng.randrange(len(tokens))
        run = tokens[start:start + rng.randrange(1, 4)]
        return T(None, ":", V(_recase(rng, " ".join(run)), quoted=True))
    if roll < 0.30:  # field phrase
        name = rng.choice(TEXT_FIELDS + IP_FIELDS + INT_FIELDS)
        leaf = _pick_leaf(rng, events, name)
        if leaf is None:
            return T(name, ":", V("missing"))
        if not isinstance(leaf, str):
            return T(name, ":", V(str(abs(leaf))))
        tokens = _tokens(leaf)
        if not tokens:
            return ast.Exists(name)
        if rng.random() < 0.3:
            return T(name, ":", V(_recase(rng, leaf), quoted=rng.random() < 0.5 or "*" in leaf or "?" in leaf))
        start = rng.randrange(len(tokens))
        run = tokens[start:start + rng.randrange(1, 4)]
        return T(name, ":", V(_recase(rng, rng.choice([" ", "-", "."]).join(run)), quoted=True))
    if roll < 0.36:  # float fields: the whole value or its integer part (see known gap 4)
        leaf = _pick_leaf(rng, events, "latency")
        return T("latency", ":", V(rng.choice([repr(leaf), str(int(leaf)) if leaf >= 1 else repr(leaf)])))
    if roll < 0.46:  # one-token wildcard
        name = rng.choice(TEXT_FIELDS + IP_FIELDS + INT_FIELDS + [None])
        leaf = _pick_leaf(rng, events, name or "eventName")
        tokens = _tokens(str(leaf)) if leaf is not None else []
        token = rng.choice(tokens) if tokens else "abc"
        cut = rng.randrange(1, len(token) + 1)
        pattern = rng.choice([token[:cut] + "*", "*" + token[cut - 1:], token[:cut - 1] + "?" + token[cut:],
                              "*" + token[cut - 1:cut] + "*"])
        return T(name, ":", V(_recase(rng, pattern)))
    if roll < 0.52:  # several tokens with a wildcard
        name = rng.choice(TEXT_FIELDS)
        leaf = _pick_leaf(rng, events, name)
        tokens = _tokens(str(leaf)) if leaf is not None else []
        if len(tokens) < 2:
            return T(name, ":", V("a* b"))
        start = rng.randrange(len(tokens) - 1)
        run = tokens[start:start + 3]
        which = rng.randrange(len(run))
        run[which] = rng.choice([run[which][:1] + "*", "*"])
        return T(name, ":", V(" ".join(run)))
    if roll < 0.57:
        return ast.Exists(rng.choice(TEXT_FIELDS + INT_FIELDS + IP_FIELDS + ["readOnly", "client.device", "nope"]))
    if roll < 0.70:  # equality
        name = rng.choice(TEXT_FIELDS + IP_FIELDS + INT_FIELDS + FLOAT_FIELDS + ["readOnly", "_type"])
        leaf = _pick_leaf(rng, events, name)
        if leaf is None:
            return T(name, "=", V("missing"))
        text = "true" if leaf is True else "false" if leaf is False else repr(leaf) if isinstance(leaf, float) else str(leaf)
        if rng.random() < 0.15:
            text = _recase(rng, text)
        if rng.random() < 0.1 and not isinstance(leaf, str):
            text = text + ".0" if "." not in text else text + "0"
        return T(name, "=", V(text, quoted=rng.random() < 0.5 or "*" in text or "?" in text))
    if roll < 0.80:  # whole-value globs
        name = rng.choice(TEXT_FIELDS + IP_FIELDS + INT_FIELDS + ["_type"])
        leaf = _pick_leaf(rng, events, name)
        text = str(leaf) if leaf is not None else "abc"
        cut = rng.randrange(1, len(text) + 1)
        pattern = rng.choice([text[:cut] + "*", text[:cut] + "*", "*" + text[cut - 1:],
                              text[:cut - 1] + "*" + text[cut:], text[:cut - 1] + "?" + text[cut:]])
        return T(name, "=", V(pattern))
    if roll < 0.88:  # comparisons
        op = rng.choice([">", ">=", "<", "<="])
        if rng.random() < 0.6:
            name = rng.choice(INT_FIELDS + FLOAT_FIELDS)
            leaf = _pick_leaf(rng, events, name)
            number = leaf if isinstance(leaf, (int, float)) else 100
            return T(name, op, V(rng.choice([str(number), repr(number + 0.5), str(int(number) - 1)])))
        if rng.random() < 0.3:
            stamp = "2026-12-20T10:%02d:%02d%sZ" % (rng.randrange(0, 60), rng.randrange(0, 60),
                                                    rng.choice(["", "", ".250"]))
            return T("_time", op, V(stamp))
        name = rng.choice(["eventName", "userIdentity.userName", "_type", "tags", "mixed"])
        leaf = _pick_leaf(rng, events, name)
        return T(name, op, V(str(leaf) if leaf is not None else "m", quoted=True))
    if roll < 0.93:  # networks
        name = rng.choice(IP_FIELDS)
        network = rng.choice(["198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8", "10.1.0.0/16", "10.2.128.0/20",
                              "198.51.100.77/32", "198.51.100.64/26", "2001:db8::/32", "0.0.0.0/0"])
        return T(name, rng.choice([":", "="]), V(network, quoted=rng.random() < 0.3))
    if roll < 0.97:  # sets
        name = rng.choice(["userIdentity.userName", "eventName", "status", "sourceIPAddress", "mixed", "_type"])
        values = []
        for _ in range(rng.randrange(1, 6)):
            leaf = _pick_leaf(rng, events, name)
            if leaf is not None:
                values.append(str(leaf))
        if name == "sourceIPAddress" and rng.random() < 0.5:
            values.append("203.0.113.0/24")
        if rng.random() < 0.1:
            values.extend("filler-%d" % n for n in range(300))
        return ast.InValues(name, tuple(values))
    if roll < 0.985:  # field globs
        return rng.choice([T("userIdentity.*", ":", V("alice")), T("**.ARN", ":", V("prod-billing")),
                           T("*Name", "=", V("GetObject")), ast.Exists("request*.key"),
                           T("**", ":", V("billing*")), ast.InValues("user*.userName", ("root", "Bob"))])
    return T("_type", ":", V(rng.choice(["okta", "CloudTrail", "aws", "audit*"])))


def random_filters(events, count=300, seed=7):
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        shape = rng.random()
        if shape < 0.45:
            node = _leaf_term(rng, events)
        elif shape < 0.60:
            node = ast.Not(_leaf_term(rng, events))
        elif shape < 0.80:
            node = ast.And(tuple(rng.choice([_leaf_term(rng, events), ast.Not(_leaf_term(rng, events))])
                                 for _ in range(rng.randrange(2, 4))))
        elif shape < 0.92:
            node = ast.Or(tuple(_leaf_term(rng, events) for _ in range(rng.randrange(2, 4))))
        else:
            node = ast.And((ast.Or((_leaf_term(rng, events), _leaf_term(rng, events))),
                            ast.Not(ast.Or((_leaf_term(rng, events), ast.Not(_leaf_term(rng, events)))))))
        out.append(node)
    return out


def search_ids(engine, index, es_query, total):
    """Every `_id` the engine returns for a query, read in pages of 10,000."""
    ids = []
    body = {"query": es_query, "size": 10000, "sort": [{"_time": {"order": "desc"}}]}
    response = engine.search([index], body)
    ids.extend(hit["_source"]["_id"] for hit in response["hits"]["hits"])
    assert response["hits"]["total"]["value"] <= max(total, 10000)
    return ids


_STORED = {}


def stored_events(events):
    """The events as the engine hands them back (see `stored_event`), computed once per list."""
    key = id(events)
    found = _STORED.get(key)
    if found is None or found[0] is not events or len(found[1]) != len(events):
        found = _STORED[key] = (events, [stored_event(event) for event in events])
    return found[1]


def check_filter(engine, index, events, node, caps=None, kinds=FROM_ENGINE, cheap=False):
    """Compile `node` (for the index profile `caps` and the field kinds the engine reports,
    or those given), run it, compare with the predicate. Returns None when the invariant
    holds, else a precise description of the difference."""
    from trailgrep.query.predicate import compile_predicate
    if kinds == FROM_ENGINE:
        kinds = engine.field_types([index])
    compiled = compile_engine_filter(node, caps, kinds, cheap=cheap)
    predicate = compile_predicate(node)
    # The events as the engine hands them back: a timestamp string comes back in UTC.
    want = set(event["_id"] for event in stored_events(events) if predicate(event))
    got = set(search_ids(engine, index, compiled.es_query, len(events)))
    missing = sorted(want - got)
    extra = sorted(got - want)
    if not missing and (not extra or not compiled.exact):
        return None
    return ("filter: %r\nes query: %r\nexact: %r\nmissing from the engine (%d): %s\n"
            "extra from the engine (%d): %s" % (node, compiled.es_query, compiled.exact, len(missing),
                                                missing[:10], len(extra), extra[:10]))


# --------------------------------------------------------------------------- table rows

#: The table of section 6 describes the forms without `_long`; the tests of this section
#: compile for an index that has no `_long` field. Long values are tested further down.
BASE = PROFILES["full"]._replace(long_paths=False)


def compile_base(node):
    return compile_engine_filter(node, BASE)


DOCS = [
    {"_id": "1", "_time": "2026-12-20T10:00:01.000Z", "_type": "aws:cloudtrail", "_file": "f1",
     "eventName": "CreateAccessKey", "sourceIPAddress": "185.220.101.4",
     "userAgent": "aws-cli/2.0.1 Python/3.11", "userIdentity": {"userName": "alice"},
     "requestParameters": {"userName": "deploy-bot"}},
    {"_id": "2", "_time": "2026-12-20T10:00:05.000Z", "_type": "aws:cloudtrail", "_file": "f1",
     "eventName": "ConsoleLogin", "sourceIPAddress": "185.220.101.4",
     "userAgent": "Mozilla/5.0 (Macintosh)", "userIdentity": {"userName": "alice"}},
    {"_id": "3", "_time": "2026-12-20T10:02:00.000Z", "_type": "aws:cloudtrail", "_file": "f1",
     "eventName": "GetObject", "sourceIPAddress": "10.0.4.17", "userAgent": "aws-cli/2.0",
     "bytes": 1048576, "status": 200,
     "requestParameters": {"bucketName": "billing-exports", "key": "2026/12/invoice.csv"}},
    {"_id": "4", "_time": "2026-12-20T10:03:00.000Z", "_type": "aws:cloudtrail", "_file": "f2",
     "eventName": "GetObject", "sourceIPAddress": "185.220.101.40", "userAgent": "aws-cli/2.0 extra",
     "bytes": 512, "status": 403},
    {"_id": "5", "_time": "2026-12-20T10:04:00.000Z", "_type": "aws:cloudtrail", "_file": "f2",
     "eventName": "PutBucketPolicy", "sourceIPAddress": "10.0.4.18", "errorCode": "AccessDenied",
     "requestParameters": {"bucketName": "prod-billing"}, "status": "403"},
    {"_id": "6", "_time": "2026-12-20T10:05:00.000Z", "_type": "aws:cloudtrail", "_file": "f2",
     "eventName": "DeleteObject", "sourceIPAddress": "10.0.4.19",
     "resources": [{"ARN": "arn:aws:s3:::prod-billing", "type": "AWS::S3::Bucket"},
                   {"ARN": "arn:aws:s3:::prod-billing/a.csv", "type": "AWS::S3::Object"}]},
    {"_id": "7", "_time": "2026-12-20T10:06:00.000Z", "_type": "okta:system", "_file": "f3",
     "eventType": "user.session.start", "client": {"ipAddress": "185.220.101.4"},
     "actor": {"alternateId": "alice@example.com"}, "blob": LONG_TOKEN},
    {"_id": "8", "_time": "2026-12-20T10:07:00.000Z", "_type": "okta:system", "_file": "f3",
     "eventType": "user.mfa.factor.deactivate", "client": {"ipAddress": "4.101.220.185"},
     "actor": {"alternateId": "bob@example.com"},
     "note": "numbers 185 and 220 and 101 and 4 appear apart", "score": 12.5, "ok": True},
]


@pytest.fixture(scope="module")
def engine():
    fake = FakeEngine()
    fake.create_index("rows")
    fake.set_caps("rows", BASE)
    fake.add("rows", DOCS)
    return fake


def run(engine, node):
    """`(es_query, exact, ids)` and a check of the invariant against the predicate."""
    compiled = compile_base(node)
    assert isinstance(compiled, EngineFilter)
    problem = check_filter(engine, "rows", DOCS, node, BASE, NO_DATES)
    assert problem is None, problem
    assert compiled.exact or compiled.notes, "an inexact filter must say why"
    ids = sorted(search_ids(engine, "rows", compiled.es_query, len(DOCS)))
    return compiled.es_query, compiled.exact, ids


def test_bare_term_is_a_phrase_on_all(engine):
    query, exact, ids = run(engine, T(None, ":", V("185.220.101.4")))
    assert query == {"match_phrase": {"_all": "185 220 101 4"}}
    assert exact and ids == ["1", "2", "7"]  # not 8: the numbers are apart or in another order
    assert run(engine, T(None, ":", V("ALICE")))[2] == ["1", "2", "7"]


def test_field_phrase(engine):
    query, exact, ids = run(engine, T("userAgent", ":", V("aws-cli/2.0", quoted=True)))
    assert query == {"match_phrase": {"userAgent": "aws cli 2 0"}}
    assert exact and ids == ["1", "3", "4"]
    assert run(engine, T("userAgent", ":", V("AWS")))[2] == ["1", "3", "4"]
    assert run(engine, T("resources.type", ":", V("object")))[2] == ["6"]


def test_field_one_token_wildcard(engine):
    query, exact, ids = run(engine, T("eventName", ":", V("Get*")))
    assert query == {"wildcard": {"eventName": {"value": "get*", "case_insensitive": True}}}
    assert exact and ids == ["3", "4"]
    assert run(engine, T("requestParameters.key", ":", V("*voic*")))[2] == ["3"]
    assert run(engine, T("userAgent", ":", V("cl?")))[2] == ["1", "3", "4"]


def test_field_several_tokens_with_wildcard(engine):
    query, exact, ids = run(engine, T("userAgent", ":", V("aws-cl*")))
    assert query == {"match_phrase": {"userAgent": "aws"}}
    assert not exact and ids == ["1", "3", "4"]
    query, exact, ids = run(engine, T("userAgent", ":", V("a* c*")))
    assert query == {"exists": {"field": "userAgent"}} and not exact


def test_exists(engine):
    query, exact, ids = run(engine, ast.Exists("errorCode"))
    assert query == {"exists": {"field": "errorCode"}}
    assert exact and ids == ["5"]
    assert run(engine, T("errorCode", ":", V("*"))) == (query, True, ["5"])


def test_equals_string(engine):
    query, exact, ids = run(engine, T("userAgent", "=", V("aws-cli/2.0")))
    assert query == {"bool": {"filter": [
        {"match_phrase": {"userAgent": "aws cli 2 0"}},
        {"range": {"userAgent": {"gte": "aws-cli/2.0", "lte": "aws-cli/2.0"}}}]}}
    assert exact and ids == ["3"]
    assert run(engine, T("userAgent", "=", V("AWS-CLI/2.0")))[2] == []  # case-sensitive
    query, exact, ids = run(engine, T("note", "=", V("---")))
    assert query == {"range": {"note": {"gte": "---", "lte": "---"}}} and exact  # no token


def test_equals_number(engine):
    query, exact, ids = run(engine, T("status", "=", V("403")))
    assert query == {"bool": {"minimum_should_match": 1, "should": [
        {"range": {"status": {"gte": 403, "lte": 403}}},
        {"bool": {"filter": [{"match_phrase": {"status": "403"}},
                             {"range": {"status": {"gte": "403", "lte": "403"}}}]}}]}}
    assert exact and ids == ["4", "5"]  # the number 403 and the text "403"
    assert run(engine, T("status", "=", V("403.0")))[2] == ["4"]
    assert run(engine, T("score", "=", V("12.50")))[2] == ["8"]


def test_equals_prefix(engine):
    query, exact, ids = run(engine, T("userAgent", "=", V("aws-cli*")))
    assert query == {"range": {"userAgent": {"gte": "aws-cli", "lt": "aws-clj"}}}
    assert exact and ids == ["1", "3", "4"]
    assert run(engine, T("userAgent", "=", V("AWS*")))[2] == []
    # A prefix of digits on a field that holds numbers is checked row by row: ranges by
    # the decade ([4, 5), [40, 50), [400, 500), ...) hold no number of 19 digits and no
    # float written with an exponent, and were called exact. `run` holds the filter to
    # the predicate, which finds 403 as a number and as text.
    query, exact, ids = run(engine, T("status", "=", V("4*")))
    assert query == {"exists": {"field": "status"}} and not exact
    assert {"4", "5"} <= set(ids)


def test_equals_other_globs(engine):
    query, exact, ids = run(engine, T("userAgent", "=", V("*cli/2*")))
    assert query == {"exists": {"field": "userAgent"}} and not exact
    query, exact, ids = run(engine, T("userAgent", "=", V("aws-cli/* extra")))
    assert query == {"match_phrase": {"userAgent": "aws cli"}} and not exact
    assert ids == ["1", "3", "4"]  # a superset; the predicate keeps only 4
    query, exact, ids = run(engine, T("status", "=", V("?03")))
    assert query == {"exists": {"field": "status"}} and not exact


def test_comparisons(engine):
    query, exact, ids = run(engine, T("bytes", ">", V("1000")))
    assert query == {"bool": {"minimum_should_match": 1, "should": [
        {"range": {"bytes": {"gt": 1000}}}, {"range": {"bytes": {"gt": "1000"}}}]}}
    assert exact and ids == ["3"]
    assert run(engine, T("status", "<=", V("403")))[2] == ["3", "4", "5"]
    query, exact, ids = run(engine, T("eventName", ">=", V("GetObject")))
    assert query == {"range": {"eventName": {"gte": "GetObject"}}}
    assert exact and ids == ["3", "4", "5"]
    query, exact, ids = run(engine, T("status", "<", V("abc")))  # numbers sort before "abc"
    assert query == {"exists": {"field": "status"}} and not exact


def test_cidr(engine):
    query, exact, ids = run(engine, T("sourceIPAddress", "=", V("185.220.101.0/24")))
    assert query == {"range": {"sourceIPAddress": {"gte": "185.220.101.", "lt": "185.220.101/"}}}
    assert not exact and ids == ["1", "2", "4"]
    assert run(engine, T("sourceIPAddress", ":", V("10.0.0.0/8")))[0] == \
        {"range": {"sourceIPAddress": {"gte": "10.", "lt": "10/"}}}
    assert run(engine, T("sourceIPAddress", "=", V("10.0.0.0/16")))[0] == \
        {"range": {"sourceIPAddress": {"gte": "10.0.", "lt": "10.0/"}}}
    assert run(engine, T("sourceIPAddress", "=", V("10.0.4.16/30")))[0] == \
        {"range": {"sourceIPAddress": {"gte": "10.0.4.", "lt": "10.0.4/"}}}
    for other in ("10.0.0.0/7", "2001:db8::/32"):
        query, exact, ids = run(engine, T("sourceIPAddress", "=", V(other)))
        assert query == {"exists": {"field": "sourceIPAddress"}} and not exact


def test_not(engine):
    query, exact, ids = run(engine, ast.Not(T("eventName", ":", V("getobject"))))
    assert query == {"bool": {"must": [{"match_all": {}}],
                              "must_not": [{"match_phrase": {"eventName": "getobject"}}]}}
    assert exact and ids == ["1", "2", "5", "6", "7", "8"]
    # `!=` is `not =`, true when the field is missing.
    assert run(engine, T("status", "!=", V("200")))[2] == ["1", "2", "4", "5", "6", "7", "8"]


def test_not_over_an_inexact_child_matches_everything(engine):
    inner = T("sourceIPAddress", "=", V("185.220.101.0/24"))
    query, exact, ids = run(engine, ast.Not(inner))
    assert query == {"match_all": {}} and not exact and len(ids) == len(DOCS)
    # Inside an `and` the inexact `not` is dropped and the other terms stay.
    query, exact, ids = run(engine, ast.And((T("eventName", ":", V("getobject")), ast.Not(inner))))
    assert query == {"match_phrase": {"eventName": "getobject"}} and not exact
    assert ids == ["3", "4"]
    # A double negation of an inexact child must not shrink the result either.
    query, exact, ids = run(engine, ast.Not(ast.Not(inner)))
    assert query == {"match_all": {}} and not exact


def test_and_or(engine):
    a, b = T("eventName", ":", V("getobject")), T("status", "=", V("403"))
    query, exact, ids = run(engine, ast.And((a, ast.Exists("bytes"))))
    assert query == {"bool": {"filter": [{"match_phrase": {"eventName": "getobject"}},
                                         {"exists": {"field": "bytes"}}]}}
    assert exact and ids == ["3", "4"]
    query, exact, ids = run(engine, ast.Or((a, ast.Exists("errorCode"))))
    assert query == {"bool": {"should": [{"match_phrase": {"eventName": "getobject"}},
                                         {"exists": {"field": "errorCode"}}],
                              "minimum_should_match": 1}}
    assert exact and ids == ["3", "4", "5"]
    query, exact, ids = run(engine, ast.And((a, ast.Not(b))))
    assert set(query["bool"]) == set(["filter", "must_not"]) and exact and ids == ["3"]
    inexact = T("userAgent", "=", V("*cli/2*"))
    assert run(engine, ast.And((a, inexact)))[1] is False
    assert run(engine, ast.Or((a, inexact)))[1] is False
    assert run(engine, ast.MatchAll()) == ({"match_all": {}}, True, [str(n) for n in range(1, 9)])
    assert run(engine, ast.And(()))[0] == {"match_all": {}}
    assert run(engine, ast.Or(()))[2] == []


def test_in_values(engine):
    query, exact, ids = run(engine, ast.InValues("userIdentity.userName", ("alice", "bob")))
    assert exact and ids == ["1", "2"]
    assert len(query["bool"]["should"]) == 2 and query["bool"]["minimum_should_match"] == 1
    assert query["bool"]["should"][0] == {"bool": {"filter": [
        {"match_phrase": {"userIdentity.userName": "alice"}},
        {"range": {"userIdentity.userName": {"gte": "alice", "lte": "alice"}}}]}}
    assert run(engine, ast.InValues("status", ("403",)))[2] == ["4", "5"]
    assert run(engine, ast.InValues("status", ()))[2] == []
    query, exact, ids = run(engine, ast.InValues("sourceIPAddress", ("10.0.4.17", "185.220.101.0/24")))
    assert query == {"exists": {"field": "sourceIPAddress"}} and not exact
    many = tuple("v%d" % n for n in range(257))
    query, exact, ids = run(engine, ast.InValues("eventName", many))
    assert query == {"exists": {"field": "eventName"}} and not exact
    assert run(engine, ast.InValues("eventName", many[:256]))[1] is True


def test_field_globs_are_never_exact(engine):
    query, exact, ids = run(engine, T("userIdentity.*", ":", V("alice")))
    assert query == {"match_phrase": {"_all": "alice"}} and not exact
    for node in (T("**.ARN", "=", V("arn:aws:s3:::prod-billing")), ast.Exists("resources.*"),
                 T("*", ">", V("5")), ast.InValues("*Name", ("GetObject",)),
                 T("_*", ":", V("f1"))):  # `_*` can match `_file`, which is not in `_all`
        query, exact, ids = run(engine, node)
        assert query == {"match_all": {}} and not exact


def test_reserved_fields(engine):
    assert run(engine, T("_type", "=", V("okta:system"))) == ({"term": {"_type": "okta:system"}}, True, ["7", "8"])
    query, exact, ids = run(engine, T("_type", ":", V("CloudTrail")))
    assert query == {"wildcard": {"_type": {"value": "*cloudtrail*", "case_insensitive": True}}}
    assert not exact and ids == ["1", "2", "3", "4", "5", "6"]
    assert run(engine, T("_type", "=", V("aws:*"))) == (
        {"range": {"_type": {"gte": "aws:", "lt": "aws;"}}}, True, ["1", "2", "3", "4", "5", "6"])
    assert run(engine, T("_file", "=", V("f3"))) == ({"term": {"_file": "f3"}}, True, ["7", "8"])
    assert run(engine, ast.Exists("_id"))[:2] == ({"match_all": {}}, False)
    assert run(engine, T("_time", ">=", V("2026-12-20T10:05:00Z"))) == (
        {"range": {"_time": {"gte": "2026-12-20T10:05:00Z"}}}, True, ["6", "7", "8"])
    assert run(engine, T("_time", "<", V("2026-12-20T10:00:05Z")))[1:] == (True, ["1"])
    query, exact, ids = run(engine, T("_time", ">", V("2026-12-20T10:05:00Z")))
    assert query == {"range": {"_time": {"gte": "2026-12-20T10:05:00Z"}}} and not exact
    query, exact, ids = run(engine, T("_time", "<=", V("2026-12-20T10:05:00.500Z")))
    assert query == {"range": {"_time": {"lt": "2026-12-20T10:05:01Z"}}} and not exact


def test_numbers_and_booleans_are_not_text_in_the_engine(engine):
    query, exact, ids = run(engine, T("status", ":", V("403")))
    assert query == {"bool": {"minimum_should_match": 1, "should": [
        {"match_phrase": {"status": "403"}},
        {"range": {"status": {"gte": 403, "lt": 404}}},
        {"range": {"status": {"gt": -404, "lte": -403}}}]}}
    assert exact and ids == ["4", "5"]
    assert run(engine, T("score", ":", V("12.5")))[1:] == (True, ["8"])
    assert run(engine, T("score", ":", V("12")))[1:] == (True, ["8"])
    assert run(engine, T("status", ":", V("40*")))[:2] == ({"exists": {"field": "status"}}, False)
    assert run(engine, T("ok", ":", V("TRUE")))[1:] == (True, ["8"])
    # A field that may hold booleans: `true` is a boolean or a text, the engine cannot say.
    compiled = compile_engine_filter(T("ok", "=", V("true")), BASE, WITH_BOOLS)
    assert compiled.es_query == {"match_phrase": {"ok": "true"}} and not compiled.exact
    assert check_filter(engine, "rows", DOCS, T("ok", "=", V("true")), BASE, WITH_BOOLS) is None
    assert sorted(search_ids(engine, "rows", compiled.es_query, len(DOCS))) == ["8"]
    # ... and a comparison that `true` or `false` satisfies as text is checked after the engine.
    assert not compile_engine_filter(T("ok", ">", V("m")), BASE, WITH_BOOLS).exact
    assert compile_engine_filter(T("ok", "<", V("a")), BASE, {"ok": frozenset(["bool", "text"])}).exact


def test_long_tokens(engine):
    # A bare term that is one token of 255 bytes or more: found by its first 200-byte chunk.
    query, exact, ids = run(engine, T("note", ":", V("apart " + LONG_TOKEN)))
    assert query == {"match_phrase": {"note": "apart"}} and not exact
    compiled = compile_base(T(None, ":", V(LONG_TOKEN)))
    assert compiled.es_query == {"match_phrase": {"_all": "z" * 200}} and not compiled.exact
    assert search_ids(engine, "rows", compiled.es_query, 8) == ["7"]
    # A whole value of 255 bytes or more is never sent as a range bound.
    compiled = compile_base(T("blob", "=", V(LONG_TOKEN)))
    assert compiled.es_query == {"match_all": {}} and not compiled.exact
    compiled = compile_base(T("blob", "=", V("x" * 260 + "*")))
    assert compiled.es_query == {"match_all": {}} and not compiled.exact
    compiled = compile_base(T("blob", ">", V("x" * 260)))
    assert "range" not in repr(compiled.es_query) and not compiled.exact


def test_errors():
    with pytest.raises(QueryError):
        compile_base(ast.InSet("user", ast.TableVar("admins")))
    with pytest.raises(QueryError):
        compile_base(ast.And((ast.MatchAll(), ast.InSet("user", ast.LookupTable("t")))))
    with pytest.raises(QueryError):
        compile_base(T("note", ":", V("---")))
    with pytest.raises(QueryError):
        compile_base(T(None, ":", V("...", quoted=True)))
    with pytest.raises(QueryError):
        compile_base(T(None, "=", V("x")))
    with pytest.raises(QueryError):
        compile_base("not a node")


# --------------------------------------------------------------------------- differential


@pytest.fixture(scope="module")
def corpus():
    events = make_corpus()
    fake = FakeEngine()
    fake.add("corpus", events)
    return fake, events


def test_differential_against_the_predicate(corpus):
    """For every random filter: the engine returns exactly the predicate's matches when the
    compiler says `exact`, and a superset otherwise."""
    fake, events = corpus
    filters = random_filters(events)
    problems = []
    exact = 0
    for node in filters:
        for kinds in (FROM_ENGINE, None):
            problem = check_filter(fake, "corpus", events, node, None, kinds)
            if problem:
                problems.append("kinds %r: %s" % (kinds, problem))
        exact += compile_engine_filter(node).exact
    assert not problems, "%d of %d filters broke the invariant:\n\n%s" % (
        len(problems), len(filters), "\n\n".join(problems[:5]))
    # The generator must exercise both kinds of result.
    assert 0.3 * len(filters) < exact < len(filters)


# --------------------------------------------------------------------------- index profiles

LEAN = PROFILES["lean"]._replace(long_paths=False)
COMPACT = PROFILES["compact"]._replace(long_paths=False)


def test_full_profile_is_the_default():
    for node in (T("eventName", ":", V("GetObject")), T(None, ":", V("198.51.100.7")),
                 T("eventName", "=", V("GetObject")), T("userAgent", ":", V("*cli*"))):
        assert compile_engine_filter(node, PROFILES["full"]) == compile_engine_filter(node)


def test_lean_profile_uses_all_and_value_columns_only():
    """event-model.md section 7: without tokens per field, `f:v` is narrowed through `_all`
    and checked; value-column forms stay exact."""
    part = compile_engine_filter(T("eventName", ":", V("GetObject")), LEAN)
    assert part.es_query == {"match_phrase": {"_all": "getobject"}} and not part.exact
    assert "_all" in part.notes[0]
    part = compile_engine_filter(T("sourceIPAddress", ":", V("198.51.100")), LEAN)
    assert part.es_query == {"match_phrase": {"_all": "198 51 100"}} and not part.exact
    part = compile_engine_filter(T("userAgent", ":", V("*cli*")), LEAN)
    assert part.es_query == {"wildcard": {"_all": {"value": "*cli*", "case_insensitive": True}}}
    assert not part.exact
    part = compile_engine_filter(T("status", ":", V("200")), LEAN)
    assert part.es_query == {"match_phrase": {"_all": "200"}} and not part.exact
    assert compile_engine_filter(T("eventName", ":", V("*")), LEAN).es_query \
        == {"exists": {"field": "eventName"}}
    part = compile_engine_filter(T("eventName", "=", V("GetObject")), LEAN)
    assert part.exact and part.es_query == {"bool": {"filter": [
        {"match_phrase": {"_all": "getobject"}},
        {"range": {"eventName": {"gte": "GetObject", "lte": "GetObject"}}}]}}
    for node in (T("eventName", "=", V("Get*")), T("bytes", ">=", V("512")), T("status", "=", V("200")),
                 ast.InValues("eventName", ("GetObject", "PutObject")), ast.Exists("errorCode"),
                 T("_type", "=", V("okta:system")), T(None, ":", V("198.51.100.7"))):
        part = compile_engine_filter(node, LEAN)
        assert part.exact, node
        text = repr(part.es_query)
        assert "'match_phrase': {'_all'" in text or "match_phrase" not in text, text
        assert "wildcard" not in text, text
    part = compile_engine_filter(T("eventName", "=", V("*Object")), LEAN)
    assert part.es_query == {"exists": {"field": "eventName"}} and not part.exact
    part = compile_engine_filter(T("note", "=", V("*: Access Denied for*")), LEAN)
    assert part.es_query == {"match_phrase": {"_all": "access denied"}} and not part.exact


def test_compact_profile_has_no_phrases():
    part = compile_engine_filter(T(None, ":", V("alice")), COMPACT)
    assert part.es_query == {"match_phrase": {"_all": "alice"}} and part.exact
    part = compile_engine_filter(T(None, ":", V("198.51.100.7")), COMPACT)
    assert not part.exact and part.es_query == {"bool": {"filter": [
        {"match_phrase": {"_all": "198"}}, {"match_phrase": {"_all": "51"}},
        {"match_phrase": {"_all": "100"}}, {"match_phrase": {"_all": "7"}}]}}
    part = compile_engine_filter(T(None, ":", V("a b a")), COMPACT)
    assert part.es_query == {"bool": {"filter": [{"match_phrase": {"_all": "a"}},
                                                 {"match_phrase": {"_all": "b"}}]}}
    part = compile_engine_filter(T("sourceIPAddress", "=", V("198.51.100.7")), COMPACT)
    assert part.exact  # the value column decides; the tokens only narrow
    assert part.es_query["bool"]["filter"][1] \
        == {"range": {"sourceIPAddress": {"gte": "198.51.100.7", "lte": "198.51.100.7"}}}
    assert not compile_engine_filter(ast.Not(T(None, ":", V("access denied"))), COMPACT).exact
    assert compile_engine_filter(ast.Not(T(None, ":", V("access denied"))), COMPACT).es_query \
        == {"match_all": {}}


@pytest.mark.parametrize("profile", ["lean", "compact"])
def test_differential_on_other_profiles(profile):
    """The same invariant on indexes that cannot answer field tokens (or phrases). The fake
    refuses the query forms such an index does not have, so this also proves none is sent."""
    events = make_corpus(800, seed=11)
    fake = FakeEngine()
    fake.create_index("corpus", profile=profile)
    fake.add("corpus", events)
    caps = fake.index_caps("corpus")
    assert caps == PROFILES[profile]
    filters = random_filters(events, count=300, seed=23)
    problems = [problem for problem in (check_filter(fake, "corpus", events, node, caps, kinds)
                                        for node in filters for kinds in (FROM_ENGINE, None))
                if problem]
    assert not problems, "%d of %d filters broke the invariant on %s:\n\n%s" % (
        len(problems), len(filters), profile, "\n\n".join(problems[:5]))
    exact = sum(compile_engine_filter(node, caps).exact for node in filters)
    assert 0.1 * len(filters) < exact < len(filters)


# --------------------------------------------------------------------------- measured on Quickwit


def stamp(key, **fields):
    event = {"_id": key, "_time": "2026-12-20T10:00:0%d.000Z" % (len(key) % 9), "_type": "t"}
    event.update(fields)
    return event


def all_hold(events, nodes, caps=None, cheap=False, **options):
    """Every filter keeps the invariant on a fresh index of `events`."""
    fake = FakeEngine()
    fake.create_index("special", profile=caps.profile if caps else None)
    fake.add("special", events)
    for key, value in options.items():
        setattr(fake, key, value)
    caps = fake.index_caps("special")
    problems = [problem for problem in (check_filter(fake, "special", events, node, caps, kinds, cheap)
                                        for node in nodes for kinds in (FROM_ENGINE, None))
                if problem]
    assert not problems, "\n\n".join(problems)


def test_fractional_bounds_are_guarded_with_whole_numbers():
    """Quickwit reads `gt 403.5` on a column of whole numbers as `gte 403`. A second range
    with the neighbouring whole number makes the pair right on every column."""
    part = compile_base(T("status", ">", V("403.5")))
    assert part.exact and part.es_query == {"bool": {"minimum_should_match": 1, "should": [
        {"bool": {"filter": [{"range": {"status": {"gt": 403.5}}}, {"range": {"status": {"gt": 403}}}]}},
        {"bool": {"filter": [{"range": {"status": {"gt": "403.5"}}}, {"range": {"status": {"gte": ""}}}]}}]}}
    part = compile_base(T("delta", "<=", V("-2.5")))
    assert part.es_query["bool"]["should"][0] == {"bool": {"filter": [
        {"range": {"delta": {"lte": -2.5}}}, {"range": {"delta": {"lt": -2}}}]}}
    part = compile_base(T("latency", "=", V("12.5")))
    assert part.exact and part.es_query["bool"]["should"][0] == {"bool": {"filter": [
        {"range": {"latency": {"gte": 12.5, "lte": 12.5}}}, {"range": {"latency": {"gt": 12, "lt": 13}}}]}}
    # A whole bound is sent as an integer, whatever way it was written.
    assert compile_base(T("latency", "<", V("1.0"))).es_query["bool"]["should"][0] \
        == {"range": {"latency": {"lt": 1}}}
    assert compile_base(T("bytes", ">=", V("512"))).es_query == {"bool": {"minimum_should_match": 1, "should": [
        {"range": {"bytes": {"gte": 512}}}, {"range": {"bytes": {"gte": "512"}}}]}}
    assert "12.5" in repr(compile_base(ast.InValues("latency", ("12.5", "7"))).es_query)
    assert not compile_base(T("status", ":", V("200.0"))).exact  # 200 and 200.0 are one number there


def fraction_filters():
    """Comparisons with numbers that are not plain integers, on the numeric fields of the
    corpus: whole-number columns, a float column and a column that also holds text."""
    nodes = []
    for name in ("status", "delta", "bytes", "latency", "mixed", "requestParameters.maxResults"):
        for text in ("403.5", "-2.5", "0.5", "200.0", "1e2", ".5", "2.50", "+5", "100.5", "-0.5", "7"):
            for op in (">", ">=", "<", "<=", "="):
                nodes.append(T(name, op, V(text)))
                nodes.append(ast.Not(T(name, op, V(text))))
            nodes.append(ast.InValues(name, (text, "abc")))
        nodes.append(T(name, ":", V("1.5")))
        nodes.append(T(name, ":", V("120.125")))
    return nodes


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_differential_with_integer_columns_read_like_quickwit(corpus, profile):
    _, events = corpus
    fake = FakeEngine()
    fake.create_index("corpus", profile=profile)
    fake.add("corpus", events)
    fake.integer_columns = True
    caps = fake.index_caps("corpus")
    nodes = list(random_filters(events, count=300, seed=77)) + fraction_filters()
    problems = [problem for problem in (check_filter(fake, "corpus", events, node, caps) for node in nodes)
                if problem]
    assert not problems, "%d of %d:\n\n%s" % (len(problems), len(nodes), "\n\n".join(problems[:5]))
    # Without the guard the same engine returns the row at the whole number.
    raw = {"range": {"status": {"gt": 403.5}}}
    assert "403" in set(str(event.get("status")) for event in events
                        if event["_id"] in search_ids(fake, "corpus", raw, len(events)))


BIG = "aws-cli/2.0 " + "x" * 300
LONG_DOCS = [
    stamp("s1", userAgent="aws-cli/2.0.1", n=5, o={"a": "short"}),
    stamp("l1", userAgent=BIG, o={"a": "y" * 255}),
    stamp("l2", userAgent=["zzz", "m" * 260]),
    stamp("s2", userAgent="Mozilla/5.0", n="7"),
    stamp("l3", only={"deep": {"leaf": "w " * 200}}),
    stamp("e1", other=1),
]


LONG_NODES = [ast.Exists("userAgent"), ast.Not(ast.Exists("userAgent")), ast.Exists("o.a"),
         ast.Exists("only.deep.leaf"), T("userAgent", "=", V("aws-cli*")),
         ast.Not(T("userAgent", "=", V("aws-cli*"))), T("userAgent", ">=", V("m")),
         T("userAgent", "<", V("b")), T("userAgent", "=", V("aws-cli/2.0.1")),
         T("userAgent", "=", V(BIG)), T("userAgent", "=", V("*cli*")), T("userAgent", "=", V("m*")),
         T("userAgent", "=", V("*x")), T("userAgent", ":", V("aws-cli")), T("userAgent", ":", V("*")),
         ast.InValues("userAgent", ("zzz", "Mozilla/5.0")), ast.InValues("userAgent", (BIG, "q")),
         ast.Not(ast.InValues("userAgent", ("zzz",))), T("userAgent", "!=", V("zzz")),
         T("n", ">", V("3")), T("userAgent", "=", V("198.51.100.0/24")),
         ast.And((T("userAgent", "=", V("aws*")), ast.Not(T("userAgent", "=", V("m*")))))]


def test_values_of_255_bytes_or_more_are_found_through_long():
    """No value column holds such a string; `_long` names the fields that have one."""
    part = compile_engine_filter(ast.Exists("userAgent"))
    assert part.exact and part.long_fields == ("userAgent",) and part.es_query == {"bool": {
        "minimum_should_match": 1, "should": [{"exists": {"field": "userAgent"}},
                                              {"term": {"_long": "userAgent"}}]}}
    part = compile_engine_filter(T("userAgent", "=", V("aws-cli*")))
    assert not part.exact and part.long_fields == ("userAgent",) and part.es_query == {"bool": {
        "minimum_should_match": 1, "should": [{"range": {"userAgent": {"gte": "aws-cli", "lt": "aws-clj"}}},
                                              {"term": {"_long": "userAgent"}}]}}
    assert any("255 bytes" in note for note in part.notes)
    assert not compile_engine_filter(T("userAgent", ">=", V("m"))).exact
    assert compile_engine_filter(T("userAgent", "=", V("aws-cli/2.0.1"))).exact   # a long value cannot equal it
    assert compile_engine_filter(T("n", ">", V("3"))).exact                        # numbers stay exact
    assert "_long" not in repr(compile_engine_filter(T("ip", "=", V("198.51.100.0/24"))).es_query)
    assert compile_engine_filter(T("userAgent", "=", V("aws-cli*")), BASE).exact   # an index without _long
    assert compile_engine_filter(T("_type", "=", V("aws*"))).exact
    nodes = LONG_NODES
    for caps in (None, PROFILES["lean"], PROFILES["compact"]):
        all_hold(LONG_DOCS, nodes, caps)
    # The engine alone, without `_long`, passes the long values over.
    fake = FakeEngine()
    fake.add("special", LONG_DOCS)
    assert search_ids(fake, "special", {"exists": {"field": "userAgent"}}, 9) == ["s2", "l2", "s1"]
    assert sorted(search_ids(fake, "special", {"terms": {"_long": ["userAgent", "only"]}}, 9)) \
        == ["l1", "l2", "l3"]


def test_exists_on_an_object_is_true_when_a_leaf_is_below_it():
    """What the engine does, and what `_long` (which lists parent paths) is built for."""
    fake = FakeEngine()
    fake.add("special", LONG_DOCS)
    for name, want in (("o", ["l1", "s1"]), ("only", ["l3"]), ("only.deep", ["l3"]), ("o.a", ["l1", "s1"])):
        part = compile_engine_filter(ast.Exists(name))
        assert part.exact and sorted(search_ids(fake, "special", part.es_query, 9)) == want


def test_exists_on_an_object_agrees_with_the_predicate():
    nodes = [ast.Exists("o"), ast.Exists("only"), T("only.deep", ":", V("*")), T("o", ":", V("*")),
             T("o", "=", V("*")), ast.Not(ast.Exists("o")), ast.Exists("o.missing")]
    for caps in (None, PROFILES["lean"], PROFILES["compact"]):
        all_hold(LONG_DOCS, nodes, caps)
        all_hold([stamp("a", o={"x": {"y": 1}}), stamp("b", o={"x": {}}), stamp("c", o=[{"z": None}]),
                  stamp("d", o=[{"z": "v"}]), stamp("e")], nodes + [ast.Exists("o.x"), ast.Exists("o.z")], caps)


def test_a_quoted_network_is_the_literal_text():
    events = [stamp("rule", cidrIp="0.0.0.0/0", peer="10.1.2.3"), stamp("host", cidrIp="10.0.0.0/8", peer="0.0.0.0")]
    quoted = T("cidrIp", "=", V("0.0.0.0/0", True))
    part = compile_engine_filter(quoted, BASE)
    assert part.exact and part.es_query == {"bool": {"filter": [
        {"match_phrase": {"cidrIp": "0 0 0 0 0"}}, {"range": {"cidrIp": {"gte": "0.0.0.0/0", "lte": "0.0.0.0/0"}}}]}}
    assert not compile_engine_filter(T("cidrIp", "=", V("0.0.0.0/0")), BASE).exact  # a network test
    nodes = [quoted, T("cidrIp", "=", V("0.0.0.0/0")), T("cidrIp", ":", V("0.0.0.0/0", True)),
             T("peer", "=", V("0.0.0.0/0")), T("peer", "=", V("10.0.0.0/8")), T("peer", "=", V("10.0.0.0/8", True)),
             T("cidrIp", ":", V("10.0.0.0/8", True)), T("_type", "=", V("0.0.0.0/0", True)),
             T("*", ":", V("0.0.0.0/0", True)), ast.Not(quoted)]
    for caps in (None, PROFILES["lean"], PROFILES["compact"]):
        all_hold(events, nodes, caps)
    fake = FakeEngine()
    fake.add("special", events)
    assert search_ids(fake, "special", part.es_query, 2) == ["rule"]


def test_a_double_star_segment_matches_zero_or_more_segments():
    events = [stamp("top", arn="alice"), stamp("deep", user={"arn": "alice"}),
              stamp("deeper", a={"b": {"arn": "alice"}}), stamp("other", barn="alice")]
    nodes = [T("**.arn", ":", V("alice")), T("**.arn", "=", V("alice")), T("a.**.arn", ":", V("alice")),
             T("**arn", ":", V("alice")), ast.Exists("**.arn")]
    all_hold(events, nodes)
    from trailgrep.query.predicate import compile_predicate
    hits = [event["_id"] for event in events if compile_predicate(nodes[0])(event)]
    assert hits == ["top", "deep", "deeper"]
    assert [e["_id"] for e in events if compile_predicate(nodes[2])(e)] == ["deeper"]
    assert [e["_id"] for e in events if compile_predicate(nodes[3])(e)] == ["top", "deep", "deeper", "other"]


WHEN = "2026-12-20T10:00:00Z"
#: The probe that was run on Quickwit 0.9.3: what a dynamic field holds, and how it answers.
DATE_DOCS = [
    stamp("d1", when=WHEN),
    stamp("d2", when="2026-12-20T10:00:00.500Z"),
    stamp("d3", when="2025-01-02T03:04:05+05:30"),
    stamp("s1", when="2026 was a year"),
    stamp("n1", when=2026),
    stamp("t1", when="2026-12-20"),
    stamp("t2", when="2026-12-20 10:00:00"),
]
#: The widest bounds Quickwit 0.9.3 reads as timestamps (measured); `0001-..` and `9999-..`
#: are read as text and find no date value.
ALL_DATES = {"gte": "1677-09-22T00:00:00Z", "lte": "2262-04-11T00:00:00Z"}
DATES = AnyKinds("text", "int", "date")


def W(op, text, quoted=False):
    return T("when", op, V(text, quoted))


DATE_NODES = [W(":", "2026"), ast.Not(W(":", "2026")), W(":", "2026-12"), W(":", WHEN), W("=", WHEN),
              W("=", "2026-12-20T10:00:00.500Z"), W("=", "2026-12-20T10:00:00.5Z"), W("=", "2026*"),
              W("=", "2026-12-20T*"), W("=", "*T10:00:00*"), W("=", "*Z"), W("=", "*:*"), W("=", "2???-*"),
              W(":", "20t10"), W(":", "*z"), W(":", "00z"), W(":", "2026-12-*"), W(":", "03:04:05"),
              W(":", "05 30"), W(":", "year"), W(":", "20"), W(":", "20*"),
              W(">=", "2026-12-20"), W(">", "2026"), W("<", "2026"), W("<", "m"), W(">", "m"), W(">", "!"),
              W(">=", WHEN), W("<=", "2025-01-02T03:04:05+05:30"), W("=", "2025-01-01T21:34:05Z"),
              W("=", "2026-12-20"), W("=", "2026-12-20 10:00:00"), W("=", "2026"),
              ast.InValues("when", (WHEN, "x")), ast.InValues("when", ("2026-12-20", 2026)),
              ast.Not(W("=", WHEN)), ast.Not(W("=", "2026*")), ast.Exists("when")]
#: Bare terms are answered from `_all`, which has a timestamp as it was written. They are
#: right for `DATE_DOCS`; see `test_a_bare_term_sees_a_timestamp_as_it_was_written`.
BARE_DATE_NODES = [T(None, ":", V("2026")), T(None, ":", V(WHEN)), T(None, ":", V("20t10"))]


def year(number):
    return {"gte": "%d-01-01T00:00:00Z" % number, "lt": "%d-01-01T00:00:00Z" % (number + 1)}


def test_a_field_that_may_hold_timestamps_asks_for_its_date_values():
    """A string in RFC 3339 form is a date in the engine: no tokens in its field, no text
    comparison. A term such a string could satisfy adds date values of the field, as few
    as the term allows, and is checked after the engine. Nothing is narrowed through
    `_all`. A field without dates is compiled as before."""
    def both(node):
        return [compile_engine_filter(node, BASE, kinds) for kinds in (None, DATES)]

    def dates(node, kinds=DATES, caps=BASE):
        part = compile_engine_filter(node, caps, kinds)
        assert not part.exact and any("timestamps" in note for note in part.notes), node
        return part.es_query["bool"]["should"][-1]

    plain = compile_engine_filter(W(":", "2026"), BASE)
    assert plain.exact and "T00:00:00Z" not in repr(plain.es_query)
    assert compile_engine_filter(W(":", "2026"), BASE, DATES).es_query["bool"]["should"][0] == plain.es_query
    for part in both(W(":", "2026")):
        assert not part.exact and any("timestamps" in note for note in part.notes)
        assert part.es_query["bool"]["should"][-1] == {"range": {"when": year(2026)}}
    assert "_all" not in repr(compile_engine_filter(W(":", "2026"), BASE, DATES).es_query)
    # A whole timestamp: the dates of that second.
    for part in both(W("=", WHEN)):
        assert not part.exact and part.es_query == {"bool": {"minimum_should_match": 1, "should": [
            {"bool": {"filter": [{"match_phrase": {"when": "2026 12 20t10 00 00z"}},
                                 {"range": {"when": {"gte": WHEN, "lte": WHEN}}}]}},
            {"range": {"when": {"gte": WHEN, "lt": "2026-12-20T10:00:01Z"}}}]}}
    assert dates(W("=", "2025-01-02T03:04:05+05:30")) \
        == {"range": {"when": {"gte": "2025-01-01T21:34:05Z", "lt": "2025-01-01T21:34:06Z"}}}
    # A prefix names a year, a month, a day, an hour, a minute or a second.
    day = {"gte": "2026-12-20T00:00:00Z", "lt": "2026-12-21T00:00:00Z"}
    assert dates(W("=", "2026*")) == {"range": {"when": year(2026)}}
    assert dates(W("=", "2026-12-20T*")) == {"range": {"when": day}}
    assert dates(W("=", "2026-12-20T10:0*")) \
        == {"range": {"when": {"gte": "2026-12-20T10:00:00Z", "lt": "2026-12-20T11:00:00Z"}}}
    assert dates(W("=", "2026-12-??T10:*")) \
        == {"range": {"when": {"gte": "2026-12-01T00:00:00Z", "lt": "2027-01-01T00:00:00Z"}}}
    assert dates(W(":", "2026-12")) \
        == {"range": {"when": {"gte": "2026-12-01T00:00:00Z", "lt": "2027-01-01T00:00:00Z"}}}
    assert dates(W(":", "2026-12-20t10:00")) \
        == {"range": {"when": {"gte": "2026-12-20T10:00:00Z", "lt": "2026-12-20T10:01:00Z"}}}
    assert dates(W(":", WHEN)) == {"range": {"when": {"gte": WHEN, "lt": "2026-12-20T10:00:01Z"}}}
    # No part of the term names a time: every date the engine can hold.
    for node in (W(":", "20t10"), W(":", "00z"), W(":", "12"), W(":", "2026*"), W("=", "*Z"), W("=", "*T10:00:00*"),
                 W("=", "2???-*"), W("<", "m"), W("=", "2026-13-01T00:00:00Z")):
        assert dates(node) == {"range": {"when": ALL_DATES}}, node
    # Comparisons: text order is time order as far as the prefix goes.
    assert dates(W(">=", "2026-12-20")) == {"range": {"when": {"gte": day["gte"], "lte": ALL_DATES["lte"]}}}
    assert dates(W(">", "2026")) == {"range": {"when": {"gte": "2026-01-01T00:00:00Z", "lte": ALL_DATES["lte"]}}}
    assert dates(W("<", "2026-12-20T10")) \
        == {"range": {"when": {"gte": ALL_DATES["gte"], "lt": "2026-12-20T11:00:00Z"}}}
    assert dates(W("<=", "2026")) == {"range": {"when": {"gte": ALL_DATES["gte"], "lt": "2027-01-01T00:00:00Z"}}}
    assert not compile_engine_filter(T("status", ">=", V("400")), BASE, None).exact
    assert compile_engine_filter(T("status", ">=", V("400")), BASE, {"status": frozenset(["int"])}).exact
    assert compile_engine_filter(W(">", "m"), BASE, DATES).exact      # no timestamp is above a letter
    assert not compile_engine_filter(W("<", "m"), BASE, DATES).exact  # every timestamp is below one
    # On an index without tokens per field the term goes through `_all`, which has the
    # string as it was written: the date values are asked for there too.
    for caps in (PROFILES["lean"], PROFILES["compact"]):
        assert dates(W(":", "2026"), caps=caps) == {"range": {"when": year(2026)}}
        assert dates(W(":", "20t04"), caps=caps) == {"range": {"when": ALL_DATES}}
    # Terms no timestamp can satisfy stay exact, whatever the field holds.
    for node in (W(":", "year"), W("=", "abc*"), W("=", "x"), ast.Exists("when"),
                 T("ip", "=", V("198.51.100.0/24"))):
        assert compile_engine_filter(node, BASE, DATES).exact == compile_engine_filter(node, BASE).exact
    assert compile_engine_filter(T("eventName", ":", V("getobject")), BASE, None).exact
    # Under `not` such a term cannot be a superset: the branch is dropped.
    part = compile_engine_filter(ast.Not(W(":", "2026")), BASE, DATES)
    assert not part.exact and part.es_query == {"match_all": {}}
    for caps in (None, PROFILES["lean"], PROFILES["compact"]):
        all_hold(DATE_DOCS, DATE_NODES + BARE_DATE_NODES, caps)


#: Terms that name a year the engine cannot hold as a date (the first thirteen), or one
#: at the edge of what it can.
OUTSIDE_NODES = [W("=", "0001-01-01T00:00:00Z"), W("=", "9999-12-31T23:59:59Z"), W(":", "0001-01-01t00:00:00z"),
                 W("=", "0001*"), W("=", "1677-*"), W("=", "2262-04-1*"), W(":", "9999"), W(":", "1601-01"),
                 W(">", "0001-01-01"), W("<", "9999"), W(">=", "1650-01-01T00:00:00Z"), W("<=", "2300"),
                 ast.InValues("when", ("0001-01-01T00:00:00Z", "2300-01-01T00:00:00Z")),
                 W("=", "1678-01-01T00:00:00Z"), W("=", "2261-12-31T23:59:59Z"), W(":", "2261-12")]
#: Timestamps of such years: in the engine they wrap around and come back as another instant.
WRAPPED_DATES = [stamp("zero", when="0001-01-01T00:00:00Z"), stamp("early", when="1650-01-01T00:00:00Z"),
                 stamp("late", when="2300-01-01T00:00:00Z"), stamp("fine", when=WHEN),
                 stamp("word", when="0001 a year")]
WRAPPED_NODES = OUTSIDE_NODES + [
    W(":", "1754"), W("=", "1754-08-30T22:43:41.128654848Z"), W("=", "1754*"), W(">", "2200"), W("<", "1800"),
    W(":", "0001"), W("=", "*Z"), W(":", "128654848z"), ast.Not(W("=", "0001-01-01T00:00:00Z"))]


def test_no_date_bound_is_outside_what_the_engine_can_hold():
    """Measured: a `range` bound before 1677-09-22 or after 2262-04-11 is read as text and
    finds no date value, so a year the engine cannot hold never becomes a bound. Such a
    value asks for every date of the field and is checked after the engine."""
    import re
    nodes = OUTSIDE_NODES
    for node in nodes:
        # A bound that is the value itself is the text form of the term, compared as text.
        own = set(node.values) if isinstance(node, ast.InValues) else set([node.value.text])
        for kinds in (None, DATES):
            for caps in (BASE, PROFILES["lean"], PROFILES["compact"]):
                part = compile_engine_filter(node, caps, kinds)
                assert not part.exact, node
                bounds = re.findall(r"'(?:gte|gt|lte|lt)': '([0-9]{4}-[0-9]{2}-[0-9]{2}T[^']*)'", repr(part.es_query))
                assert bounds, node
                for bound in set(bounds) - own:
                    assert ALL_DATES["gte"] <= bound <= ALL_DATES["lte"], (node, bound)
    for node in nodes[:13]:
        part = compile_engine_filter(node, BASE, DATES)
        if isinstance(node, ast.InValues):
            assert repr(part.es_query).count(repr({"range": {"when": ALL_DATES}})) == 2
        else:
            assert part.es_query["bool"]["should"][-1] == {"range": {"when": ALL_DATES}}, node
    # The values wrap around in the engine: what comes back is another instant.
    assert sorted(stored_event(event)["when"] for event in WRAPPED_DATES[:3]) == [
        "1715-06-13T00:25:26.290448384Z", "1754-08-30T22:43:41.128654848Z", "2234-07-22T23:34:33.709551616Z"]
    for caps in (None, PROFILES["lean"], PROFILES["compact"]):
        all_hold(WRAPPED_DATES, WRAPPED_NODES, caps)


#: Other spellings of a timestamp that the engine keeps as dates (measured): a lower-case
#: `t` or `z`, and another character between the date and the time.
ODD_DATES = [stamp("low", when="2026-12-20t10:00:00z"), stamp("space", when="2026-12-20 10:00:00Z"),
             stamp("odd", when="2026-12-20x10:00:00+05:30"), stamp("under", when="2026-12-20_10:00:00.25Z")]
ODD_NODES = [W(":", "20t10"), W(":", "20x10"), W(":", "20 10"), W(":", "10 00"), W(":", "00z"), W(":", "25z"),
             W(":", "*x1*"), W(":", "2?x*"), W(":", "20_10"), W("=", "2026-12-20t10:00:00z"),
             W("=", "2026-12-20 10:00:00Z"), W("=", "2026-12-20x10:00:00+05:30"),
             W("=", "2026-12-20_10:00:00.25Z"), W("=", "2026-12-20 1*"), W("=", "*x10*"), W("=", "*_10:*"),
             W("=", "*z"), W("=", "*Z"), W("=", "????-??-??t*"), W(">", "2026-12-20 "), W("<", "2026-12-20u"),
             ast.InValues("when", ("2026-12-20 10:00:00Z", "2026-12-20t10:00:00z")),
             ast.Not(W(":", "20x10")), ast.Not(W("=", "2026-12-20 1*")),
             W(":", "20t04"), W(":", "04:30"), W("=", "2026-12-20T04:30:00Z"), W("=", "2026-12-20T10:00:00Z"),
             W("=", "2026-12-20T10:00:00.25Z"), W("=", "2026-12-20T04*"), W(":", "2026-12-20t04:30:00z"),
             W(">", "2026-12-20T05"), W("<", "2026-12-20T05"), W(">=", "2026-12-20T10:00:00.2")]


def test_the_predicate_sees_a_date_the_way_the_engine_hands_it_back():
    """Measured: `2026-12-20t10:00:00z`, `2026-12-20 10:00:00Z` and `2026-12-20x10:00:00+05:30`
    are dates, and come back as `2026-12-20T10:00:00Z` and `2026-12-20T04:30:00Z`. A term
    is right about the string that comes back, on every profile."""
    probe = FakeEngine()
    probe.add("main", ODD_DATES)
    assert search_ids(probe, "main", {"match_phrase": {"when": "2026"}}, len(ODD_DATES)) == []  # no tokens
    assert probe.field_types(["main"], ["when"]) == {"when": frozenset(["date"])}
    assert sorted(event["when"] for event in probe.events("main")) == [
        "2026-12-20T04:30:00Z", "2026-12-20T10:00:00.25Z", "2026-12-20T10:00:00Z", "2026-12-20T10:00:00Z"]

    def found(node, caps=None):
        from trailgrep.query.predicate import compile_predicate
        fake = FakeEngine()
        fake.create_index("main", profile=caps.profile if caps else None)
        fake.add("main", ODD_DATES)
        part = compile_engine_filter(node, fake.index_caps("main"), fake.field_types(["main"]))
        hits = fake.search(["main"], {"query": part.es_query, "size": 100})["hits"]["hits"]
        keep = compile_predicate(node)
        return sorted(hit["_source"]["_id"] for hit in hits if part.exact or keep(hit["_source"]))

    for caps in (None, PROFILES["lean"], PROFILES["compact"]):
        assert found(W("=", "2026-12-20T10:00:00Z"), caps) == ["low", "space"]
        assert found(W("=", "2026-12-20t10:00:00z"), caps) == ["low", "space"]   # the same instant
        assert found(W(":", "20t04"), caps) == ["odd"] and found(W(":", "20x10"), caps) == []
        assert found(W("=", "*Z"), caps) == ["low", "odd", "space", "under"]
        assert found(W(">", "2026-12-20T05"), caps) == ["low", "space", "under"]
        all_hold(ODD_DATES + DATE_DOCS, ODD_NODES + DATE_NODES, caps)
    # These terms ask for the date values of the field, or they would find nothing.
    for node in (W(":", "20x10"), W("=", "*x10*"), W("=", "2026-12-20 1*"), W(":", "2?x*"),
                 W("=", "2026-12-20_10:00:00.25Z"), W(":", "20t04")):
        part = compile_engine_filter(node, BASE, DATES)
        assert not part.exact and "'range': {'when'" in repr(part.es_query), node
    for node in (W("=", "*admin*"), W(":", "ad*"), W(":", "2x1y")):   # two letters: no timestamp
        assert "2262-04-11" not in repr(compile_engine_filter(node, BASE, DATES).es_query), node


def test_a_bare_term_finds_a_timestamp_by_the_spelling_the_engine_shows():
    """Known gap 10 of the compiler. `_all` is built at ingest: it holds a timestamp as it
    was written and in the spelling the engine hands back. A bare term is answered from
    `_all`, so it finds the event by what is shown (and by what was written)."""
    from trailgrep.query.predicate import compile_predicate
    fake = FakeEngine()
    fake.add("main", ODD_DATES)
    shown = dict((event["_id"], event) for event in fake.events("main"))
    assert shown["odd"]["when"] == "2026-12-20T04:30:00Z"

    def engine_ids(text):
        part = compile_engine_filter(T(None, ":", V(text)), None, fake.field_types(["main"]))
        assert part.exact
        return sorted(search_ids(fake, "main", part.es_query, len(ODD_DATES)))

    def shown_ids(text):
        keep = compile_predicate(T(None, ":", V(text)))
        return sorted(key for key, event in shown.items() if keep(event))

    assert engine_ids("20t04") == shown_ids("20t04") == ["odd"]
    assert engine_ids("20x10") == ["odd"]          # as it was written
    assert engine_ids("2026") == shown_ids("2026") == ["low", "odd", "space", "under"]


def test_the_engine_spelling_of_a_timestamp_is_the_one_the_fake_stores():
    from trailgrep.query.enginefilter import engine_timestamp, same_instant
    from trailgrep.engine import fake as fake_module
    spellings = ["2026-12-20T10:00:00Z", "2026-12-20t10:00:00z", "2026-12-20 10:00:00Z", "2026-12-20x10:00:00Z",
                 "2026-12-20T10:00:00.500Z", "2026-12-20T10:00:00.123456789Z", "2026-12-20T15:30:00+05:30",
                 "2026-12-31T23:59:60Z", "2026-12-20T10:00Z", "2026-12-20T10:00:00+0530", "2026-12-20T10:00:00",
                 "2026-12-20", "2026-13-20T10:00:00Z", "0001-01-01T00:00:00Z", "1650-01-01T00:00:00Z",
                 "2300-01-01T00:00:00+14:00", "9999-12-31T23:59:59.999999999Z", "plain", "", 7, None]
    for text in spellings:
        is_date = isinstance(text, str) and fake_module._date_nanos(text) is not None
        assert engine_timestamp(text) == (stored_event({"f": text})["f"] if is_date else None), text
    assert engine_timestamp("2026-12-20t15:30:00.500+05:30") == "2026-12-20T10:00:00.5Z"
    # Equality terms are put in that spelling; other terms and other fields are left alone.
    node = ast.And((T("_time", "=", V("2026-12-20T09:07:45.000Z")), ast.Not(T("ts", "=", V("2026-12-20T15:30:00+05:30", True))),
                    ast.InValues("when", ("2026-12-20t10:00:00z", "x")), T("_type", "=", V("2026-12-20T09:07:45.000Z")),
                    T("ts", ":", V("2026-12-20T09:07:45.000Z")), T("ts", ">", V("2026-12-20T09:07:45.000Z")),
                    T("a*", "=", V("2026-12-20T09:07:45.000Z")), T("ts", "=", V("2026-12-20?09:07:45.000Z"))))
    assert same_instant(node) == ast.And((
        T("_time", "=", V("2026-12-20T09:07:45Z")), ast.Not(T("ts", "=", V("2026-12-20T10:00:00Z", True))),
        ast.InValues("when", ("2026-12-20T10:00:00Z", "x"))) + node.children[3:])
    same = T("ts", "=", V("2026-12-20T10:00:00Z"))
    assert same_instant(same) is same and same_instant(ast.MatchAll()) == ast.MatchAll()
    # `_time=` is narrowed to the second of the instant and checked row by row.
    part = compile_engine_filter(T("_time", "=", V("2026-12-20T09:07:45.5Z")))
    assert part.exact is False and part.es_query == {"range": {"_time": {
        "gte": "2026-12-20T09:07:45Z", "lt": "2026-12-20T09:07:46Z"}}}
    several = compile_engine_filter(ast.InValues("_time", ("2026-12-20T09:07:45Z", "2026-12-20T09:09:00Z")))
    assert several.exact is False and len(several.es_query["bool"]["should"]) == 2
    assert compile_engine_filter(ast.InValues("_time", ("2026-12-20T09:07:45Z", "soon"))).es_query == {"match_all": {}}


def test_kinds_make_terms_exact_that_numbers_and_booleans_would_spoil():
    text = {"f": frozenset(["text"])}
    whole = {"f": frozenset(["int"])}
    mixed = {"f": frozenset(["text", "int", "float", "bool"])}
    cases = [T("f", ":", V("200.0")), T("f", ":", V("007")), T("f", ":", V("0")), T("f", ":", V("1e3")),
             T("f", ":", V("5*")), T("f", "=", V("true")), T("f", "=", V("tr*")), T("f", "=", V("-*")),
             T("f", "<", V("abc")), T("f", ">", V("m")), ast.InValues("f", ("200", "2.50")),
             T("f", ":", V("12.5"))]
    for node in cases:
        assert compile_engine_filter(node, BASE, text).exact, node
        assert not compile_engine_filter(node, BASE, mixed).exact or node == cases[-1], node
    # Text only: the forms hold no numeric clause at all.
    assert compile_engine_filter(T("f", ":", V("200")), BASE, text).es_query == {"match_phrase": {"f": "200"}}
    assert compile_engine_filter(T("f", ">", V("5")), BASE, text).es_query == {"range": {"f": {"gt": "5"}}}
    assert compile_engine_filter(T("f", "=", V("2.50")), BASE, text).es_query == {"bool": {"filter": [
        {"match_phrase": {"f": "2 50"}}, {"range": {"f": {"gte": "2.50", "lte": "2.50"}}}]}}
    # Whole numbers only: `0` cannot be a fraction, `200.0` cannot be an integer's text.
    assert compile_engine_filter(T("f", ":", V("0")), BASE, whole).exact
    assert not compile_engine_filter(T("f", ":", V("200.0")), BASE, whole).exact
    assert compile_engine_filter(T("f", ":", V("200.0")), BASE, {"f": frozenset(["float", "text"])}).exact
    # A field the engine did not list has no value in range; a kind this compiler does not
    # know means anything is possible.
    assert compile_engine_filter(T("gone", ":", V("007")), BASE, {}).exact
    assert not compile_engine_filter(T("f", ":", V("007")), BASE, {"f": frozenset(["other"])}).exact
    events = [stamp("a", f="200.0"), stamp("b", f="007"), stamp("c", f="0"), stamp("d", f="true"),
              stamp("e", f="-5"), stamp("g", f="abc"), stamp("h", f="2.50"), stamp("i", f="1e3"),
              stamp("j", f="tr"), stamp("k", f="12.5 ms")]
    numbers = [stamp("a", f=200), stamp("b", f=7), stamp("c", f=0), stamp("d", f=-5), stamp("e", f=12)]
    for caps in (None, PROFILES["lean"], PROFILES["compact"]):
        all_hold(events, cases, caps)
        all_hold(numbers, cases, caps)
        all_hold(events + [stamp("x", f=True), stamp("y", f=200.0), stamp("z", f=0.5)], cases, caps)


def test_a_token_of_255_bytes_is_not_indexed():
    """The engine keeps a token of 254 bytes and drops one of 255, and the row check
    does the same. While the row check kept the one of 255 bytes it knew a token that
    no index holds: `edge:k*` is answered from the index and called exact, and the event
    whose value is that one token was not returned."""
    from trailgrep.query.predicate import compile_predicate
    events = [stamp("k254", edge="k" * 254), stamp("k255", edge="k" * 255), stamp("k256", edge="k" * 256),
              stamp("mix", edge="head %s tail" % ("k" * 255)), stamp("mix6", edge="head %s tail" % ("k" * 256)),
              stamp("short", edge="kk head")]
    assert compile_engine_filter(T("edge", ":", V("k" * 254))).exact
    assert not compile_engine_filter(T("edge", ":", V("k" * 255))).exact
    # The row check refuses a term whose only token is that long, at 255 bytes as at 256.
    for size in (255, 256):
        for field in ("edge", None):
            with pytest.raises(QueryError):
                compile_predicate(T(field, ":", V("k" * size)))
    assert compile_predicate(T("edge", ":", V("k" * 254)))(events[0])
    nodes = [T("edge", ":", V("k" * 254)), T(None, ":", V("k" * 254)), T("edge", ":", V("head")), ast.Exists("edge")]
    nodes += [T("edge", "=", V("k" * size)) for size in (254, 255, 256)]
    # In a phrase the long token is dropped and its neighbours are what is asked for.
    nodes += [T("edge", ":", V("head %s" % ("k" * size))) for size in (255, 256)]
    # A wildcard in the field meets the tokens that the index holds and no other.
    wildcards = [T("edge", ":", V("k*")), T("edge", ":", V("kkkk*")), T("edge", ":", V("head k*"))]
    all_hold(events, nodes + wildcards)
    stored = stored_events(events)
    found = [sorted(event["_id"] for event in stored if compile_predicate(node)(event)) for node in wildcards]
    assert found == [["k254", "short"], ["k254"], []]


def test_a_field_of_whole_numbers_answers_a_token_from_its_value_column():
    """Without tokens per field `f:200` goes through `_all` and is checked after the
    engine. A whole number has one token, its digits, so on a field that holds nothing
    else the term is the numbers 200 and -200: exact, from the value column."""
    lean = PROFILES["lean"]._replace(long_paths=False)
    whole = {"f": frozenset(["int"])}
    part = compile_engine_filter(T("f", ":", V("200")), lean, whole)
    assert part.exact and part.es_query == {"bool": {"minimum_should_match": 1, "should": [
        {"range": {"f": {"gte": 200, "lte": 200}}}, {"range": {"f": {"gte": -200, "lte": -200}}}]}}
    assert compile_engine_filter(T("f", ":", V("-200")), lean, whole).es_query == part.es_query
    assert compile_engine_filter(T("f", ":", V("200", True)), lean, whole).es_query == part.es_query
    assert compile_engine_filter(T("f", ":", V("0")), lean, whole).es_query == {"range": {"f": {"gte": 0, "lte": 0}}}
    none = compile_engine_filter(T("f", ":", V("007")), lean, whole)
    assert none.exact and none.es_query == {"bool": {"must": [{"match_all": {}}], "must_not": [{"match_all": {}}]}}
    assert compile_engine_filter(ast.Not(T("f", ":", V("200"))), lean, whole).exact
    # With `_long` the events that hold a long string in the field are let through, and
    # the executor uses the exact form when there are none.
    guarded = compile_engine_filter(T("f", ":", V("200")), PROFILES["lean"], whole)
    assert not guarded.exact and guarded.long_fields == ("f",)
    assert guarded.es_query["bool"]["should"] == [part.es_query, {"term": {"_long": "f"}}]
    # Anything else about the field or the value: through `_all`, as before.
    through = {"match_phrase": {"_all": "200"}}
    for kinds in (None, {"f": frozenset(["int", "text"])}, {"f": frozenset(["int", "float"])},
                  {"f": frozenset(["float"])}, {"f": frozenset(["int", "date"])}, {"f": frozenset(["text"])}):
        other = compile_engine_filter(T("f", ":", V("200")), lean, kinds)
        assert not other.exact and through in (other.es_query, other.es_query.get("bool", {}).get("should", [None])[0])
    for text in ("2*", "200 300", "12.5", "x200", str(2 ** 63)):
        assert not compile_engine_filter(T("f", ":", V(text)), lean, whole).exact, text
    # The full profile has the tokens and is not changed.
    assert compile_engine_filter(T("f", ":", V("200")), BASE, whole).es_query["bool"]["should"][0] == {
        "match_phrase": {"f": "200"}}
    numbers = [stamp("a", f=200), stamp("b", f=-200), stamp("c", f=0), stamp("d", f=7), stamp("e", f=[5, -12]),
               stamp("g", f=2000), stamp("h", f=2 ** 63 - 1), stamp("i", f=10 ** 15), stamp("j", g="200")]
    nodes = [T("f", ":", V(text)) for text in ("200", "-200", "0", "7", "007", "5", "12", "2000", "20", "2*",
                                                "5 12", "12.5", str(2 ** 63 - 1), str(10 ** 15), str(2 ** 63))]
    nodes += [ast.Not(nodes[0]), ast.Or((nodes[0], T("g", ":", V("200")))), T("g", ":", V("200"))]
    for caps in (PROFILES["lean"], PROFILES["compact"], lean, None):
        all_hold(numbers, nodes, caps)
        all_hold(numbers + [stamp("k", f="200 ok")], nodes, caps)       # text as well: the old way
        # A long string in the field: in no column, shown as no kind, found through `_long`.
        all_hold(numbers + [stamp("l", f="200 " + "x" * 300)], nodes, caps)


# --------------------------------------------------------------------------- globs narrowed by wildcards

def wild(name, glob):
    return {"wildcard": {name: {"value": glob, "case_insensitive": True}}}


def narrowed(name, terms):
    """The form of a narrowed glob on an index without tokens per field."""
    return {"bool": {"minimum_should_match": 1, "should": [
        {"bool": {"filter": [{"exists": {"field": name}}] + terms}}, {"term": {"_long": name}}]}}


def test_the_parts_of_a_glob_that_a_token_of_the_value_must_hold():
    parts = compiler_module._glob_tokens
    assert parts("*AccessKey*") == ([], ["*accesskey*"])
    assert parts("*svc-backup*") == ([], ["*svc", "backup*"])
    assert parts("Create*Key") == ([], ["create*", "*key"])
    assert parts("cre?teaccesskey") == ([], ["cre*", "*teaccesskey"])        # `?` may be a separator
    assert parts("*.example.com") == (["example", "com"], [])                 # whole tokens only
    assert parts("*one two three*") == (["two"], ["*one", "three*"])
    assert parts("*a_bcd*") == ([], ["bcd*"])                                 # `a` is too short, `_` separates
    assert parts("*Ke*") == ([], []) and parts("a*b") == ([], []) and parts("?") == ([], [])
    assert parts("*KEY*key*Key*") == ([], ["*key*"])                          # once
    assert parts("*" + "x" * 300 + "*") == ([], [])                           # no token is that long
    assert parts("*\u041a\u043b\u044e\u0447-\u0414\u043e\u0441\u0442\u0443\u043f*") == ([], ["*\u043a\u043b\u044e\u0447", "\u0434\u043e\u0441\u0442\u0443\u043f*"])
    # A mark written as its own character may be part of the word in the engine.
    assert parts("*abc\u0301def ghi*") == ([], ["*abc*", "*def", "ghi*"])
    assert parts("*\u039f\u0394\u039f\u03a3*") == ([], ["*\u03bf\u03b4\u03bf\u03c3*"])   # no final sigma


def test_a_glob_over_the_whole_value_is_narrowed_through_all():
    """The engine query for the globs that were measured on Quickwit 0.9.3: wildcard terms
    on `_all` (which answers `*accesskey*` where the field itself has no tokens), the
    field's value column, and `_long` for a value too long to have tokens."""
    lean, compact = PROFILES["lean"], PROFILES["compact"]
    for caps in (lean, compact):
        one = compile_engine_filter(T("eventName", "=", V("*AccessKey*")), caps)
        assert one.es_query == narrowed("eventName", [wild("_all", "*accesskey*")])
        assert not one.exact and one.long_fields == ("eventName",)
        assert one.notes == ["a glob over the whole value: the candidates for eventName=*AccessKey* are "
                             "narrowed through _all (*accesskey*) and then checked row by row"]
        assert compile_engine_filter(T("eventName", "=", V("*Key*")), caps).es_query \
            == narrowed("eventName", [wild("_all", "*key*")])
        # A whole token and the start of one are looked up; a piece that starts with `*`
        # makes the engine walk every term (measured: seconds on a cold index). Only the
        # longest such piece is sent. The narrow form, the default, sends it beside the
        # cheaper pieces; the cheap form leaves it out and says so.
        def both(name, glob, cheap_terms, behind):
            cheap = compile_engine_filter(T(name, "=", V(glob)), caps, cheap=True)
            narrow = compile_engine_filter(T(name, "=", V(glob)), caps)
            assert cheap.es_query == narrowed(name, cheap_terms), (glob, cheap.es_query)
            assert narrow.es_query == narrowed(name, cheap_terms + [wild("_all", behind)]), (glob, narrow.es_query)
            assert cheap.dropped == (behind,) and narrow.dropped == () and not cheap.exact and not narrow.exact
            return cheap, narrow

        cheap, narrow = both("user", "*svc-backup*", [wild("_all", "backup*")], "*svc")
        assert "narrowed through _all (backup*)" in cheap.notes[0]
        assert "narrowed through _all (backup* and *svc)" in narrow.notes[0]
        cheap, narrow = both("errorMessage", "*svc-snowflake-loader*",
                             [{"match_phrase": {"_all": "snowflake"}}, wild("_all", "loader*")], "*svc")
        assert "narrowed through _all (snowflake and loader*)" in cheap.notes[0]
        assert "narrowed through _all (snowflake and loader* and *svc)" in narrow.notes[0]
        both("userIdentity.arn", "*ecs-task-checkout*", [{"match_phrase": {"_all": "task"}}, wild("_all", "checkout*")],
             "*ecs")
        both("eventName", "cre?teAccessKey", [wild("_all", "cre*")], "*teaccesskey")
        phrase = {"match_phrase": {"_all": "example com"}} if caps is lean \
            else {"bool": {"filter": [{"match_phrase": {"_all": "example"}}, {"match_phrase": {"_all": "com"}}]}}
        cheap, narrow = both("host", "*0007.example.com", [phrase], "*0007")
        assert "narrowed through _all (example and com)" in cheap.notes[0]
        assert "narrowed through _all (example and com and *0007)" in narrow.notes[0]
        both("host", "web?0007.example.com", [phrase, wild("_all", "web*")], "*0007")
        both("f", "*abcd-efg-*xyz*-hij", [{"match_phrase": {"_all": "efg"}}, {"match_phrase": {"_all": "hij"}}],
             "*abcd")                                                              # the longest of two
        # Nothing was left out: both forms are one.
        for glob in ("*AccessKey*", "*Access*Key*", "*AccessKey-v2", "Create*", "*Ke*", "*.example.com"):
            cheap = compile_engine_filter(T("eventName", "=", V(glob)), caps, cheap=True)
            assert cheap.dropped == () and cheap.es_query == compile_engine_filter(
                T("eventName", "=", V(glob)), caps).es_query, glob
        # Nothing but pieces that start with `*`: the longest one alone (the first on a tie).
        assert compile_engine_filter(T("eventName", "=", V("*Access*Key*")), caps).es_query \
            == narrowed("eventName", [wild("_all", "*access*")])
        assert compile_engine_filter(T("eventName", "=", V("*Key*Access*")), caps).es_query \
            == narrowed("eventName", [wild("_all", "*access*")])
        assert compile_engine_filter(T("eventName", "=", V("*abc*xyz")), caps).es_query \
            == narrowed("eventName", [wild("_all", "*abc*")])
        # A whole token of one or two characters is cheap but narrows little: it is sent,
        # and the piece that starts with `*` stays.
        assert compile_engine_filter(T("f", "=", V("*AccessKey-v2")), caps).es_query \
            == narrowed("f", [{"match_phrase": {"_all": "v2"}}, wild("_all", "*accesskey")])
    # With tokens per field the same wildcards are asked of the field.
    full = compile_engine_filter(T("eventName", "=", V("*AccessKey*")))
    assert full.es_query == {"bool": {"minimum_should_match": 1, "should": [
        wild("eventName", "*accesskey*"), {"term": {"_long": "eventName"}}]}}
    assert "narrowed through the tokens of eventName (*accesskey*)" in full.notes[0]
    full = compile_engine_filter(T("errorMessage", "=", V("*svc-snowflake-loader*")), cheap=True)
    assert full.dropped == ("*svc",) and full.es_query == {"bool": {"minimum_should_match": 1, "should": [
        {"bool": {"filter": [{"match_phrase": {"errorMessage": "snowflake"}}, wild("errorMessage", "loader*")]}},
        {"term": {"_long": "errorMessage"}}]}}
    full = compile_engine_filter(T("errorMessage", "=", V("*svc-snowflake-loader*")))
    assert full.dropped == () and full.es_query["bool"]["should"][0]["bool"]["filter"][2:] == [wild("errorMessage", "*svc")]
    # Nothing to narrow with: as before.
    old = "a glob over the whole value is checked after the engine"
    for text in ("*Ke*", "a*b", "*x", "?b?"):
        short = compile_engine_filter(T("eventName", "=", V(text)), lean)
        assert short.notes == [old] and "wildcard" not in repr(short.es_query), text
    # A glob a number can match, a prefix, an index without `_long`: as before.
    assert "wildcard" not in repr(compile_engine_filter(T("status", "=", V("*200*")), lean).es_query)
    assert "wildcard" not in repr(compile_engine_filter(T("eventName", "=", V("Create*")), lean).es_query)
    assert "wildcard" not in repr(compile_engine_filter(T("eventName", "=", V("*AccessKey*")), LEAN).es_query)
    # A timestamp is kept as a date: the dates of the field are asked for beside the tokens.
    dated = compile_engine_filter(T("when", "=", V("*2026-12*")), lean, AnyKinds("text", "date"))
    assert dated.es_query["bool"]["should"] == [narrowed("when", [wild("_all", "*2026")]),
                                               {"range": {"when": compiler_module._ALL_DATES}}]


def test_wildcards_across_several_tokens_are_asked_of_all_one_token_at_a_time():
    for caps in (PROFILES["lean"], PROFILES["compact"]):
        part = compile_engine_filter(T("userAgent", ":", V("aws-cli/2.* pyth?n")), caps)
        assert not part.exact
        assert part.es_query == {"bool": {"filter": [
            {"match_phrase": {"_all": "aws cli 2"}} if caps.all_positions
            else {"bool": {"filter": [{"match_phrase": {"_all": "aws"}}, {"match_phrase": {"_all": "cli"}},
                                      {"match_phrase": {"_all": "2"}}]}},
            wild("_all", "pyth?n")]}}
    bare = compile_engine_filter(T(None, ":", V("create*-acc?ss-k*")))
    assert not bare.exact and bare.es_query == {"bool": {"filter": [wild("_all", "create*"), wild("_all", "acc?ss")]}}
    # A pattern that starts with a wildcard is left out beside a cheaper one, and beside
    # a plain token of three characters or more; alone, the longest is asked for.
    def term(text, cheap):
        return compile_engine_filter(T(None, ":", V(text)), cheap=cheap)

    assert term("*ate-acc?ss", True).es_query == wild("_all", "acc?ss") and term("*ate-acc?ss", True).dropped == ("*ate",)
    assert term("*ate-acc?ss", False).es_query == {"bool": {"filter": [wild("_all", "acc?ss"), wild("_all", "*ate")]}}
    assert term("*ate-access", True).es_query == {"match_phrase": {"_all": "access"}}
    assert term("*ate-access", False).es_query == {"bool": {"filter": [{"match_phrase": {"_all": "access"}},
                                                                     wild("_all", "*ate")]}}
    for cheap in (True, False):
        assert term("*ate-?ccess", cheap).es_query == wild("_all", "?ccess")          # the longest, alone
        assert term("*ate-v2", cheap).es_query == {"bool": {"filter": [{"match_phrase": {"_all": "v2"}},
                                                                      wild("_all", "*ate")]}}
        assert term("*ate-?ccess", cheap).dropped == ()


GLOB_DOCS = [
    stamp("g01", eventName="CreateAccessKey", user="svc-backup"),
    stamp("g02", eventName="DeleteAccessKey", user="Svc-Backup-02"),
    stamp("g03", eventName="ListAccessKeys", user="alice"),
    # The tokens are in another field: a candidate on `_all`, not a match.
    stamp("g04", eventName="GetObject", user="bob", note="rotated the AccessKey of svc-backup"),
    stamp("g05", eventName="createaccesskey", user="backup-svc"),             # a glob minds the case
    stamp("g06", eventName="Create_Access_Key", user="svc_backup"),
    stamp("g07", eventName="x" * 120 + "AccessKey" + "y" * 200, user="u" * 260 + "-backup"),   # tokens over 255 bytes
    stamp("g08", eventName=["PutObject", "UpdateAccessKey"], user=["carol", "svc-backup-eu"]),
    stamp("g09", eventName="\u041a\u043b\u044e\u0447-\u0414\u043e\u0441\u0442\u0443\u043f\u0430", user="jos\u00e9-backup"),
    stamp("g10", eventName=12345, user=True),
    stamp("g11", eventName="2026-12-20T10:00:00Z", user="2026-12-20 backup"),
    stamp("g12", eventName="Key", user="ab"),
    stamp("g13", eventName="AccessKey " + "pad " * 80, user="svc-backup " + "pad " * 80),  # long value, short tokens
    stamp("g14", eventName="GetAccessKeyLastUsed", user="SVC-BACKUP"),
    stamp("g15", other="CreateAccessKey svc-backup"),
    stamp("g16", eventName="Get\u00c9tatKey", user="\u00e9tat-svc-backup"),
    stamp("g17", eventName="acce\u0301sKey", user="svc\u2014backup"),      # a combining accent, a dash
]
GLOBS = [
    ("eventName", "*AccessKey*"), ("eventName", "*accesskey*"), ("eventName", "*ACCESSKEY*"),      # infix, case
    ("eventName", "*Key*"), ("eventName", "*Key"), ("eventName", "*Keys"), ("eventName", "Create*Key"),
    ("eventName", "Cre?teAccessKey"), ("eventName", "*Access?Key"), ("eventName", "*ss?ey*"), ("eventName", "C*A*K*"),
    ("eventName", "*e*"), ("eventName", "*Ke*"), ("eventName", "?ey"), ("eventName", "*Access_Key"),
    ("eventName", "*x" + "x" * 100 + "Access*"), ("eventName", "*" + "y" * 150),                   # inside a long token
    ("eventName", "*pad pad*"), ("eventName", "AccessKey pad*pad "), ("eventName", "*\u0414\u043e\u0441\u0442\u0443\u043f*"),
    ("eventName", "\u041a\u043b\u044e\u0447-*\u0430"), ("eventName", "*\u00c9tat*"), ("eventName", "*\u00e9tat*"),
    ("eventName", "*2026*"), ("eventName", "*T10:00*"), ("eventName", "*234*"), ("eventName", "*s\u0301Key"),
    ("eventName", "acce*Key"),
    ("user", "*svc-backup*"), ("user", "*-backup"), ("user", "svc?backup"), ("user", "*Backup-0?"),
    ("user", "*vc-back*"), ("user", "jos?-*"), ("user", "*\u00e9-back*"), ("user", "*backup p*"),
    ("user", "*" + "u" * 200 + "*"), ("user", "*u-backup"), ("user", "*ru*"), ("user", "*SVC*"), ("user", "svc\u2014*"),
    ("other", "*AccessKey svc*"), ("other", "*Key*backup"),
]


@pytest.mark.parametrize("profile", ["full", "lean", "compact"])
def test_narrowed_globs_lose_no_event(profile):
    """Infix, prefix and suffix runs, punctuation, `?`, runs too short to use, tokens and
    values over the engine's limits, mixed case and other scripts, on every profile, with
    the field kinds known and not known: no event the row check accepts is missing from
    the engine's candidates."""
    nodes = [T(name, "=", V(glob)) for name, glob in GLOBS]
    nodes += [ast.Not(nodes[0]), ast.And((nodes[0], T("user", "=", V("*backup*")))),
              ast.Or((nodes[3], T("user", "=", V("*vc-back*"))))]
    nodes += [T(None, ":", V(text)) for text in ("*cess-key", "svc-*up", "*ate?-acc*-k?y", "*reate*-*ccess*")]
    all_hold(GLOB_DOCS, nodes, PROFILES[profile])                 # the narrow form
    all_hold(GLOB_DOCS, nodes, PROFILES[profile], cheap=True)     # and the cheap one
    cheaper = [node for node in nodes
               if compile_engine_filter(node, PROFILES[profile], cheap=True).dropped]
    assert len(cheaper) >= 10, "few of the globs have a piece that the cheap form leaves out"
    # The narrowing does narrow: far fewer candidates than "the field exists".
    fake = FakeEngine()
    fake.create_index("special", profile=profile)
    fake.add("special", GLOB_DOCS)
    compiled = compile_engine_filter(T("eventName", "=", V("*AccessKey*")), PROFILES[profile],
                                     fake.field_types(["special"]))
    found = sorted(search_ids(fake, "special", compiled.es_query, 99))
    # g05 differs in case only; g07 and g13 are long values; g04 has the word in another field.
    want = ["g01", "g02", "g03", "g05", "g07", "g08", "g13", "g14"]
    assert found == (want if profile == "full" else sorted(want + ["g04"]))
    assert len(search_ids(fake, "special", {"exists": {"field": "eventName"}}, 99)) == 14
