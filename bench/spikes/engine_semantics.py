"""Probe how Quickwit 0.9.3 behaves on the query shapes Trailgrep depends on.

Standard library only, so it runs on any Python 3.9+. Needs a Quickwit node on
127.0.0.1:7280. Prints one JSON line per probe.

Part A: tokenisation, exact match, wildcard, numeric, exists, ES DSL, aggregations.
Part B: differential test for issue #7006, where (A OR B) AND (x OR y OR z) may drop hits.
"""

from __future__ import annotations

import json
import random
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "http://127.0.0.1:7280/api/v1"


def http(method, path, body=None, ctype="application/json"):
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("content-type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw)
        except ValueError:
            return err.code, {"raw": raw.decode(errors="replace")[:300]}


def recreate(index_config):
    http("DELETE", "/indexes/" + index_config["index_id"])
    status, body = http("POST", "/indexes", index_config)
    if status != 200:
        print(json.dumps({"create_failed": index_config["index_id"], "status": status, "body": body}))
        return False
    return True


def ingest(index_id, docs, commit="force"):
    payload = "\n".join(json.dumps(d) for d in docs).encode()
    for attempt in range(30):
        status, body = http("POST", "/%s/ingest?commit=%s" % (index_id, commit), payload, "application/x-ndjson")
        if status == 200:
            return body
        if status in (429, 503):
            time.sleep(1.0)
            continue
        return {"status": status, "body": body}
    return {"status": "gave_up"}


def native(index_id, query, **params):
    qs = {"query": query, "max_hits": 50}
    qs.update(params)
    status, body = http("GET", "/%s/search?%s" % (index_id, urllib.parse.urlencode(qs)))
    if status != 200:
        return {"error": status, "message": (body or {}).get("message", body)}
    return {"n": body["num_hits"], "ids": sorted(h.get("id") for h in body["hits"])}


def es(index_id, body):
    status, resp = http("POST", "/_elastic/%s/_search" % index_id, body)
    if status != 200:
        return {"error": status, "message": resp}
    hits = resp.get("hits", {})
    out = {
        "n": (hits.get("total") or {}).get("value"),
        "ids": [h["_source"].get("id") for h in hits.get("hits", [])],
    }
    if hits.get("hits"):
        out["last_sort"] = hits["hits"][-1].get("sort")
    if "aggregations" in resp:
        out["aggs"] = resp["aggregations"]
    return out


def all_text(doc):
    """Concatenate every leaf value, the way the ingest layer will fill `_all`."""
    parts = []

    def walk(value):
        if isinstance(value, dict):
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
        elif value is not None:
            parts.append(str(value))

    walk(doc)
    return " ".join(parts)


def part_a():
    index_id = "sem-a"
    config = {
        "version": "0.8",
        "index_id": index_id,
        "doc_mapping": {
            "mode": "dynamic",
            "dynamic_mapping": {
                "indexed": True, "stored": True, "tokenizer": "default",
                "record": "position", "expand_dots": True, "fast": True,
            },
            "field_mappings": [
                {"name": "ts", "type": "datetime", "input_formats": ["rfc3339"],
                 "fast": True, "fast_precision": "milliseconds"},
                {"name": "_all", "type": "text", "tokenizer": "default",
                 "record": "position", "stored": False, "fast": False},
                {"name": "source_type", "type": "text", "tokenizer": "raw", "fast": True},
            ],
            "timestamp_field": "ts",
        },
        "search_settings": {"default_search_fields": ["_all"]},
        "indexing_settings": {"commit_timeout_secs": 5},
    }
    if not recreate(config):
        config["doc_mapping"]["field_mappings"][1]["name"] = "all_text"
        config["search_settings"]["default_search_fields"] = ["all_text"]
        if not recreate(config):
            return
    all_field = config["doc_mapping"]["field_mappings"][1]["name"]
    long_token = "Z" * 300
    docs = [
        {"id": 1, "ts": "2026-12-20T10:00:01Z", "source_type": "aws:cloudtrail", "eventName": "CreateAccessKey",
         "sourceIPAddress": "185.220.101.4", "userAgent": "aws-cli/2.0.1 Python/3.11",
         "userIdentity": {"userName": "alice"}, "requestParameters": {"userName": "deploy-bot"}},
        {"id": 2, "ts": "2026-12-20T10:00:05Z", "source_type": "aws:cloudtrail", "eventName": "ConsoleLogin",
         "sourceIPAddress": "185.220.101.4", "userAgent": "Mozilla/5.0 (Macintosh)",
         "userIdentity": {"userName": "alice"}},
        {"id": 3, "ts": "2026-12-20T10:02:00Z", "source_type": "aws:cloudtrail", "eventName": "GetObject",
         "sourceIPAddress": "10.0.4.17", "userAgent": "aws-cli/2.0", "bytes": 1048576, "status": 200,
         "requestParameters": {"bucketName": "billing-exports", "key": "2026/12/invoice.csv"}},
        {"id": 4, "ts": "2026-12-20T10:03:00Z", "source_type": "aws:cloudtrail", "eventName": "GetObject",
         "sourceIPAddress": "185.220.101.40", "userAgent": "aws-cli/2.0 extra", "bytes": 512, "status": 403},
        {"id": 5, "ts": "2026-12-20T10:04:00Z", "source_type": "aws:cloudtrail", "eventName": "PutBucketPolicy",
         "sourceIPAddress": "10.0.4.18", "errorCode": "AccessDenied",
         "requestParameters": {"bucketName": "prod-billing"}},
        {"id": 6, "ts": "2026-12-20T10:05:00Z", "source_type": "aws:cloudtrail", "eventName": "DeleteObject",
         "sourceIPAddress": "10.0.4.19",
         "resources": [{"ARN": "arn:aws:s3:::prod-billing", "type": "AWS::S3::Bucket"},
                       {"ARN": "arn:aws:s3:::prod-billing/a.csv", "type": "AWS::S3::Object"}]},
        {"id": 7, "ts": "2026-12-20T10:06:00Z", "source_type": "okta", "eventType": "user.session.start",
         "client": {"ipAddress": "185.220.101.4"}, "actor": {"alternateId": "alice@example.com"},
         "blob": long_token},
        {"id": 8, "ts": "2026-12-20T10:07:00Z", "source_type": "okta", "eventType": "user.mfa.factor.deactivate",
         "client": {"ipAddress": "4.101.220.185"}, "actor": {"alternateId": "bob@example.com"},
         "note": "numbers 185 and 220 and 101 and 4 appear apart"},
    ]
    for doc in docs:
        doc[all_field] = all_text(doc)
    print(json.dumps({"ingest_a": ingest(index_id, docs), "all_field": all_field}))

    native_probes = [
        ("bare_ip_tokens", "185.220.101.4"),
        ("bare_ip_phrase", '"185.220.101.4"'),
        ("bare_word", "alice"),
        ("bare_word_upper", "ALICE"),
        ("field_token_mixed_case", "eventName:GetObject"),
        ("field_token_lower", "eventName:getobject"),
        ("field_phrase", 'userAgent:"aws-cli/2.0"'),
        ("field_exact_range", 'userAgent:["aws-cli/2.0" TO "aws-cli/2.0"]'),
        ("field_exact_range_unquoted", "eventName:[GetObject TO GetObject]"),
        ("substring_wildcard", "requestParameters.key:*invoice*"),
        ("substring_wildcard_partial", "requestParameters.key:*voic*"),
        ("prefix_mixed_case", "eventName:Get*"),
        ("prefix_lower", "eventName:get*"),
        ("array_of_objects", "resources.type:object"),
        ("array_arn_token", "resources.ARN:prod"),
        ("num_gt", "bytes:>1000"),
        ("num_eq", "status:403"),
        ("num_range", "status:[400 TO 499]"),
        ("exists", "errorCode:*"),
        ("not_exists", "NOT errorCode:* AND source_type:aws\\:cloudtrail"),
        ("ip_on_dynamic_field", "sourceIPAddress:185.220.101.4"),
        ("ip_on_dynamic_phrase", 'sourceIPAddress:"185.220.101.4"'),
        ("long_token_term", "blob:" + long_token),
        ("long_token_wildcard", "blob:ZZZ*"),
        ("term_set", "eventName:IN [getobject consolelogin]"),
        ("regex_native", "eventName:/get.*/"),
        ("dotted_value", 'eventType:"user.session.start"'),
        ("raw_field", "source_type:okta"),
        ("time_bounded", "*"),
    ]
    for label, query in native_probes:
        extra = {}
        if label == "time_bounded":
            extra = {"start_timestamp": 1797760920, "end_timestamp": 1797761040}
        print(json.dumps({"probe": label, "q": query[:60], "r": native(index_id, query, **extra)}))

    es_probes = [
        ("es_terms_range", {"query": {"bool": {"filter": [
            {"terms": {"eventName": ["getobject", "putbucketpolicy"]}},
            {"range": {"bytes": {"gte": 1000}}}]}}}),
        ("es_wildcard_ci", {"query": {"wildcard": {"userAgent": {"value": "*CLI*", "case_insensitive": True}}}}),
        ("es_regexp", {"query": {"regexp": {"eventName": {"value": "get.*"}}}}),
        ("es_term_ci", {"query": {"term": {"eventName": {"value": "GetObject", "case_insensitive": True}}}}),
        ("es_match_phrase", {"query": {"match_phrase": {"userAgent": "aws-cli/2.0"}}}),
        ("es_sort_page1", {"query": {"match_all": {}}, "size": 3, "sort": [{"ts": {"order": "asc"}}]}),
        ("es_aggs", {"query": {"match_all": {}}, "size": 0, "aggs": {
            "names": {"terms": {"field": "eventName", "size": 5}},
            "per_min": {"date_histogram": {"field": "ts", "fixed_interval": "2m"}},
            "ips": {"cardinality": {"field": "sourceIPAddress"}},
            "bytes_p": {"percentiles": {"field": "bytes", "percents": [50, 95]}},
            "bytes_stats": {"stats": {"field": "bytes"}}}}),
        ("es_agg_nested_terms", {"query": {"match_all": {}}, "size": 0, "aggs": {
            "by_src": {"terms": {"field": "source_type"}, "aggs": {
                "by_name": {"terms": {"field": "eventName", "size": 3}}}}}}),
        ("es_composite", {"query": {"match_all": {}}, "size": 0, "aggs": {
            "c": {"composite": {"size": 3, "sources": [
                {"src": {"terms": {"field": "source_type"}}},
                {"name": {"terms": {"field": "eventName"}}}]}}}}),
    ]
    page1 = None
    for label, body in es_probes:
        result = es(index_id, body)
        if label == "es_sort_page1":
            page1 = result
        print(json.dumps({"probe": label, "r": result})[:900])
    if page1 and page1.get("last_sort"):
        body = {"query": {"match_all": {}}, "size": 3, "sort": [{"ts": {"order": "asc"}}],
                "search_after": page1["last_sort"]}
        print(json.dumps({"probe": "es_search_after", "r": es(index_id, body)}))


def part_b(num_docs=300000, trials=150):
    index_id = "sem-b"
    config = {
        "version": "0.8",
        "index_id": index_id,
        "doc_mapping": {
            "mode": "strict",
            "field_mappings": [
                {"name": "id", "type": "u64", "stored": True, "fast": True},
                {"name": "a", "type": "text", "tokenizer": "raw", "fast": True},
                {"name": "k", "type": "text", "tokenizer": "raw", "fast": True},
            ],
        },
        "indexing_settings": {"commit_timeout_secs": 5},
    }
    if not recreate(config):
        return
    rng = random.Random(7)
    a_values = ["a%d" % i for i in range(12)]
    k_values = ["k%d" % i for i in range(800)]
    docs = [{"id": i, "a": rng.choice(a_values), "k": rng.choice(k_values)} for i in range(num_docs)]
    batch = 60000
    for start in range(0, num_docs, batch):
        last = start + batch >= num_docs
        result = ingest(index_id, docs[start:start + batch], commit="force" if last else "auto")
        if "num_ingested_docs" not in (result or {}):
            print(json.dumps({"ingest_b_problem": result}))
    time.sleep(8)
    status, body = http("GET", "/%s/search?query=*&max_hits=0" % index_id)
    print(json.dumps({"sem_b_docs": (body or {}).get("num_hits"), "expected": num_docs}))

    shapes = {"or_or": 0, "in_in": 0, "es_bool_terms": 0, "or_in": 0}
    examples = []
    for _ in range(trials):
        a_pick = rng.sample(a_values, 2)
        k_pick = rng.sample(k_values, rng.choice([3, 5, 8]))
        truth = sum(1 for d in docs if d["a"] in a_pick and d["k"] in k_pick)
        queries = {
            "or_or": "(%s) AND (%s)" % (" OR ".join("a:" + v for v in a_pick),
                                         " OR ".join("k:" + v for v in k_pick)),
            "in_in": "a:IN [%s] AND k:IN [%s]" % (" ".join(a_pick), " ".join(k_pick)),
            "or_in": "(%s) AND k:IN [%s]" % (" OR ".join("a:" + v for v in a_pick), " ".join(k_pick)),
        }
        for shape, query in queries.items():
            status, body = http("GET", "/%s/search?%s" % (
                index_id, urllib.parse.urlencode({"query": query, "max_hits": 0})))
            got = (body or {}).get("num_hits")
            if got != truth:
                shapes[shape] += 1
                if len(examples) < 3:
                    examples.append({"shape": shape, "q": query, "got": got, "truth": truth})
        es_body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
            {"terms": {"a": a_pick}}, {"terms": {"k": k_pick}}]}}}
        status, resp = http("POST", "/_elastic/%s/_search" % index_id, es_body)
        got = (((resp or {}).get("hits") or {}).get("total") or {}).get("value")
        if got != truth:
            shapes["es_bool_terms"] += 1
            if len(examples) < 5:
                examples.append({"shape": "es_bool_terms", "got": got, "truth": truth})
    print(json.dumps({"bug_7006_mismatches_out_of": trials, "by_shape": shapes, "examples": examples}))


def part_c():
    """Exact whole-value match on a tokenised dynamic field. Needs the index from part A."""
    index_id = "sem-a"
    exact = {"range": {"userAgent": {"gte": "aws-cli/2.0", "lte": "aws-cli/2.0"}}}
    probes = [
        ("exact_range_only", {"query": exact}),
        ("exact_phrase_and_range", {"query": {"bool": {"filter": [
            {"match_phrase": {"userAgent": "aws-cli/2.0"}}, exact]}}}),
        ("exact_range_wrong_case", {"query": {"range": {"userAgent": {"gte": "AWS-CLI/2.0", "lte": "AWS-CLI/2.0"}}}}),
        ("exact_nested_path", {"query": {"range": {"requestParameters.bucketName": {
            "gte": "prod-billing", "lte": "prod-billing"}}}}),
        ("exact_array_value", {"query": {"range": {"resources.type": {
            "gte": "AWS::S3::Object", "lte": "AWS::S3::Object"}}}}),
        ("ip_prefix_range_text", {"query": {"range": {"sourceIPAddress": {
            "gte": "185.220.101.", "lt": "185.220.101/"}}}}),
        ("query_string_escaped", {"query": {"query_string": {
            "query": "source_type:\"aws:cloudtrail\" AND eventName:(getobject OR consolelogin)"}}}),
        ("count_only", {"query": {"match_all": {}}, "size": 0, "track_total_hits": True}),
    ]
    for label, body in probes:
        print(json.dumps({"probe": label, "r": es(index_id, body)})[:400])


def part_c():
    """Exact whole-value match on a tokenised dynamic field. Needs the index from part A."""
    index_id = "sem-a"
    exact = {"range": {"userAgent": {"gte": "aws-cli/2.0", "lte": "aws-cli/2.0"}}}
    probes = [
        ("exact_range_only", {"query": exact}),
        ("exact_phrase_and_range", {"query": {"bool": {"filter": [
            {"match_phrase": {"userAgent": "aws-cli/2.0"}}, exact]}}}),
        ("exact_range_wrong_case", {"query": {"range": {"userAgent": {"gte": "AWS-CLI/2.0", "lte": "AWS-CLI/2.0"}}}}),
        ("exact_nested_path", {"query": {"range": {"requestParameters.bucketName": {
            "gte": "prod-billing", "lte": "prod-billing"}}}}),
        ("exact_array_value", {"query": {"range": {"resources.type": {
            "gte": "AWS::S3::Object", "lte": "AWS::S3::Object"}}}}),
        ("ip_prefix_range_text", {"query": {"range": {"sourceIPAddress": {
            "gte": "185.220.101.", "lt": "185.220.101/"}}}}),
        ("query_string_escaped", {"query": {"query_string": {
            "query": "source_type:\"aws:cloudtrail\" AND eventName:(getobject OR consolelogin)"}}}),
        ("count_only", {"query": {"match_all": {}}, "size": 0, "track_total_hits": True}),
    ]
    for label, body in probes:
        print(json.dumps({"probe": label, "r": es(index_id, body)})[:400])


if __name__ == "__main__":
    which = sys.argv[1] if len(sys.argv) > 1 else "ab"
    if "a" in which:
        part_a()
    if "b" in which:
        part_b()
    if "c" in which:
        part_c()
    if "c" in which:
        part_c()
