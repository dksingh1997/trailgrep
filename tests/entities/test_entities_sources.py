"""Entities as three network and platform sources produce them: Zeek DNS, Zeek HTTP and
Kubernetes audit logs.

The fixtures under `fixtures/` are written for these tests in the layout of the public
datasets the benchmarks use (Zeek logs as tab-separated lines without a header, audit
events as one JSON object per line), with documentation addresses and names. They go
through the real ingest pipeline, so what is checked is what a search returns: the
source's own normalised `ecs.*` fields, read by the one field table."""

import os
import shutil

import pytest

from trailgrep.api.testing import FakeApp
from trailgrep.auth import Principal
from trailgrep.entities import entities_of_event, resolve
from trailgrep.entities import service as entity_service
from trailgrep.entities.fields import address_of
from trailgrep.ingest.pipeline import IndexRule, process_object
from trailgrep.objstore import LocalStore

NOW = 1797854400.0   # 2026-12-21T12:00:00Z
FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
SOURCES = (("zeek_dns.log", "zeek:dns", "zeek/dns.log"),
           ("zeek_http.log", "zeek:http", "zeek/http.log"),
           ("k8s_audit.log", "k8s:audit", "k8s/audit.log"))


def ingested(tmp_path, source_type):
    """The events of one fixture as the pipeline makes them."""
    for name, kind, key in SOURCES:
        if kind != source_type:
            continue
        root = tmp_path / kind.replace(":", "_")
        os.makedirs(str(root / os.path.dirname(key)))
        shutil.copy(os.path.join(FIXTURES, name), str(root / key))
        store = LocalStore(str(root))
        info = list(store.list(""))[0]
        rule = IndexRule(id="rule_fixture", name="fixture", index="main", source_type=kind,
                         key_regex="")
        return list(process_object(store, info, rule))
    raise AssertionError("no fixture for %s" % source_type)


def entities(event):
    return [(entity.kind, entity.value, entity.role) for entity in entities_of_event(event)]


@pytest.fixture()
def app(tmp_path):
    made = FakeApp(now=lambda: NOW)
    for _, kind, _ in SOURCES:
        made.engine.add("main", ingested(tmp_path, kind))
    made.services["entities"] = entity_service.create(made)
    return made


def run_for(app):
    return lambda text, start, end, limit, max_scan=None: app.query(
        Principal.system(), text, start=start, end=end, limit=limit, max_scan=max_scan)


# -- what one event mentions -------------------------------------------------------------


def test_zeek_dns_gives_the_queried_name_and_both_addresses(tmp_path):
    events = ingested(tmp_path, "zeek:dns")
    assert len(events) == 6 and all(event["_type"] == "zeek:dns" for event in events)
    assert entities(events[0]) == [("ip", "192.0.2.10", "source"),
                                   ("ip", "192.0.2.53", "destination"),
                                   ("domain", "www.example.com", "queried")]
    assert entities(events[1])[-1] == ("domain", "no-such-host.example.net", "queried")
    # The fixture asks for `WWW.Example.COM.`: names in the DNS do not depend on case,
    # and the source writes the queried name in lower case.
    assert entities(events[3]) == [("ip", "2001:db8::10", "source"),
                                   ("ip", "2001:db8::53", "destination"),
                                   ("domain", "www.example.com", "queried")]
    # A reverse lookup asks for a name, however much it looks like an address.
    assert entities(events[5])[-1] == ("domain", "10.2.0.192.in-addr.arpa", "queried")
    # The name is in two normalised fields; it is one entity.
    for event in events:
        assert [kind for kind, _, _ in entities(event)].count("domain") == 1


def test_zeek_http_gives_the_host_header_and_never_the_user_agent(tmp_path):
    events = ingested(tmp_path, "zeek:http")
    assert len(events) == 6
    assert entities(events[0]) == [("ip", "192.0.2.10", "source"),
                                   ("ip", "203.0.113.80", "destination"),
                                   ("host", "www.example.com", "resource"),
                                   ("domain", "www.example.com", "requested")]
    assert ("user", "admin", "actor") in entities(events[1])
    for event in events:
        agent = event["ecs"].get("user_agent", {}).get("original")
        values = [value for _, value, _ in entities(event)]
        assert agent not in values and not any("Mozilla" in value or "curl" in value
                                               for value in values)
    # A request without a Host header mentions the two addresses and nothing else.
    assert entities(events[5]) == [("ip", "192.0.2.12", "source"),
                                   ("ip", "203.0.113.80", "destination")]


def test_a_host_header_that_is_an_address_is_the_address_not_a_domain(tmp_path):
    events = ingested(tmp_path, "zeek:http")
    # The source keeps the host of the header in `url.domain` and its port apart.
    assert events[2]["ecs"]["url"]["domain"] == "198.51.100.25"
    assert events[3]["ecs"]["url"]["domain"] == "198.51.100.25"
    assert events[3]["ecs"]["url"]["port"] == 8080
    assert events[4]["ecs"]["url"]["domain"] == "2001:db8::80"
    assert events[1]["ecs"]["url"]["domain"] == "intranet.example.com"
    for event, client, server in ((events[2], "192.0.2.11", "198.51.100.25"),
                                  (events[3], "192.0.2.11", "198.51.100.25"),
                                  (events[4], "2001:db8::10", "2001:db8::80")):
        assert entities(event) == [("ip", client, "source"), ("ip", server, "destination")]


def test_an_address_named_only_by_the_host_header_is_still_found():
    # Through a proxy the connection goes to the proxy and the header names the target.
    event = {"ecs": {"source": {"ip": "192.0.2.10"}, "destination": {"ip": "192.0.2.99"},
                     "url": {"domain": "198.51.100.25", "port": 8443},
                     "resource": {"name": "198.51.100.25", "type": "host"}}}
    assert entities(event) == [("ip", "192.0.2.10", "source"),
                               ("ip", "192.0.2.99", "destination"),
                               ("ip", "198.51.100.25", "requested")]
    assert [(e.kind, e.value) for e in entities_of_event(event, ["domain", "host"])] == []
    assert [(e.kind, e.value) for e in entities_of_event(event, ["ip"])][-1] == (
        "ip", "198.51.100.25")
    # A device known only by its address stays a host: nothing else names the address.
    device = {"ecs": {"resource": {"name": "192.0.2.77", "type": "host"}}}
    assert entities(device) == [("host", "192.0.2.77", "resource")]


def test_address_of_tells_addresses_from_names():
    assert address_of("198.51.100.25") == "198.51.100.25"
    assert address_of("2001:db8::80") == "2001:db8::80"
    assert address_of("2001:DB8:0:0::80") == "2001:db8::80"
    # A port or brackets are the source's to take off (`url.port`); they are not undone here.
    for name in ("www.example.com", "intranet.example.com:8080", "10.2.0.192.in-addr.arpa",
                 "1.2.3.4.example.com", "198.51.100.25:8080", "[2001:db8::80]", "localhost",
                 "12345", "", "999.1.1.1"):
        assert address_of(name) is None, name


def test_kubernetes_audit_gives_the_user_and_the_source_address(tmp_path):
    events = ingested(tmp_path, "k8s:audit")
    assert len(events) == 6
    # The object of the request is a `resource`, as `namespace/name`.
    assert entities(events[0]) == [("user", "jane@example.com", "actor"),
                                   ("ip", "198.51.100.40", "source"),
                                   ("resource", "payments/db-credentials", "resource")]
    # A service account is a user by name and by uid.
    assert entities(events[1]) == [
        ("user", "system:serviceaccount:payments:deployer", "actor"),
        ("user", "5e2b7f0c-1111-4222-8333-444455556666", "actor"),
        ("ip", "10.0.4.17", "source"), ("resource", "payments/api-7d9f", "resource")]
    assert entities(events[2])[0] == ("user", "system:node:node-1.example.internal", "actor")
    assert entities(events[4]) == [("user", "system:anonymous", "actor"),
                                   ("ip", "203.0.113.99", "source")]
    # A request that came through a proxy names both: the client first, then the proxy.
    assert events[3]["ecs"]["related"]["ip"] == ["198.51.100.40", "10.0.0.5"]
    assert entities(events[3]) == [("user", "jane@example.com", "actor"),
                                   ("ip", "198.51.100.40", "source"),
                                   ("ip", "10.0.0.5", "related"),
                                   ("resource", "break-glass", "resource")]
    # Impersonation: the caller acts, the impersonated user is the target.
    assert entities(events[5])[:2] == [("user", "jane@example.com", "actor"),
                                       ("user", "ops-bot", "target")]
    # The user agent is not an entity, and a request about no named object has no resource.
    for event in events:
        assert [kind for kind, _, _ in entities(event)
                if kind not in ("user", "ip", "resource")] == []
        assert not any("kubectl" in value for _, value, _ in entities(event))
    assert "resource" not in [kind for kind, _, _ in entities(events[2])]


# -- the same through search, page and timeline ------------------------------------------


def test_the_three_sources_resolve_through_search(app):
    service = app.services["entities"]
    domains = service.search(run_for(app), kind="domain", q="")["items"]
    assert {item["value"] for item in domains} == {
        "www.example.com", "no-such-host.example.net", "mail.example.org",
        "workstation7", "10.2.0.192.in-addr.arpa", "intranet.example.com"}
    by_value = {item["value"]: item for item in domains}
    assert by_value["www.example.com"]["sources"] == ["zeek:dns", "zeek:http"]
    # two lookups and one request; the name is in two fields of each lookup, counted once
    assert by_value["www.example.com"]["events"] == 3
    assert by_value["www.example.com"]["events_exact"] is True
    assert by_value["www.example.com"]["first_seen_at"] == "2026-12-20T10:00:00.1Z"
    users = {item["value"] for item in service.search(run_for(app), kind="user", q="")["items"]}
    assert {"jane@example.com", "system:serviceaccount:payments:deployer", "system:anonymous",
            "ops-bot", "admin"} <= users
    addresses = {item["value"]: item
                 for item in service.search(run_for(app), kind="ip", q="")["items"]}
    assert addresses["198.51.100.40"]["sources"] == ["k8s:audit"]
    assert addresses["198.51.100.25"]["sources"] == ["zeek:http"]
    assert addresses["192.0.2.10"]["sources"] == ["zeek:dns", "zeek:http"]
    # the proxy of the Kubernetes request is found through `ecs.related.ip`, and the
    # client, which is in `source.ip` and `related.ip` of the same events, counts once
    assert addresses["10.0.0.5"]["sources"] == ["k8s:audit"] and addresses["10.0.0.5"]["events"] == 1
    assert addresses["198.51.100.40"]["events"] == 3
    hosts = {item["value"] for item in service.search(run_for(app), kind="host", q="")["items"]}
    assert hosts == {"www.example.com", "intranet.example.com"}
    resources = {item["value"]: item
                 for item in service.search(run_for(app), kind="resource", q="")["items"]}
    # Kubernetes objects are resources; the hosts and domains of the Zeek logs are not
    assert set(resources) == {"payments/db-credentials", "payments/api-7d9f", "break-glass",
                              "payments/app-config"}
    assert resources["break-glass"]["sources"] == ["k8s:audit"]
    page = service.summary(run_for(app), "resource", "payments/db-credentials")
    assert page["events"] == 1 and page["sources"][0]["type"] == "k8s:audit"
    assert ("user", "jane@example.com") in {(item["kind"], item["value"])
                                             for item in page["related"]}
    everything = service.search(run_for(app), q="", limit=500)
    assert everything["partial"] is False and everything["capped"] == []
    listed = {(item["kind"], item["value"]) for item in everything["items"]}
    assert ("ip", "198.51.100.25") in listed and ("host", "198.51.100.25") not in listed
    assert ("domain", "198.51.100.25") not in listed and ("domain", "2001:db8::80") not in listed
    assert not any("Mozilla" in item["value"] or "kubectl" in item["value"]
                   for kind in (None, "user", "host", "domain")
                   for item in service.search(run_for(app), kind=kind, q="")["items"])


def test_pages_of_a_domain_a_kubernetes_user_and_an_address(app):
    service = app.services["entities"]
    page = service.summary(run_for(app), "domain", "www.example.com")
    assert page["events"] == 3 and page["partial"] is False
    assert [(item["type"], item["events"]) for item in page["sources"]] == [
        ("zeek:dns", 2), ("zeek:http", 1)]
    assert page["first_seen_at"] == "2026-12-20T10:00:00.1Z"
    assert page["last_seen_at"] == "2026-12-20T10:00:10Z"
    assert {(item["kind"], item["value"]) for item in page["related"]} == {
        ("ip", "192.0.2.10"), ("ip", "192.0.2.53"), ("ip", "203.0.113.80"),
        ("ip", "2001:db8::10"), ("ip", "2001:db8::53"), ("host", "www.example.com")}

    page = service.summary(run_for(app), "user", "jane@example.com")
    assert page["events"] == 3 and page["sources"][0]["type"] == "k8s:audit"
    assert {(item["kind"], item["value"]) for item in page["related"]} == {
        ("ip", "198.51.100.40"), ("ip", "10.0.0.5"), ("user", "ops-bot"),
        ("resource", "payments/db-credentials"), ("resource", "break-glass"),
        ("resource", "payments/app-config")}
    lines = service.timeline(run_for(app), "user", "jane@example.com")["items"]
    assert [(line["action"], line["outcome"], line["role"]) for line in lines] == [
        ("get", "success", "actor"), ("delete", "failure", "actor"), ("get", "success", "actor")]
    assert lines[0]["summary"] == "get by jane@example.com"

    page = service.summary(run_for(app), "ip", "198.51.100.25")
    assert page["events"] == 2 and page["sources"][0]["type"] == "zeek:http"
    assert [(item["kind"], item["value"]) for item in page["related"]] == [("ip", "192.0.2.11")]
    line = service.timeline(run_for(app), "ip", "198.51.100.25")["items"][0]
    assert line["role"] == "destination" and line["action"] == "GET"
    assert line["entities"] == [{"kind": "ip", "value": "192.0.2.11", "role": "source"}]


def test_values_from_these_sources_are_classified_by_their_shape():
    assert resolve("www.example.com")[0].kind == "domain"
    assert resolve("198.51.100.25:8080")[0] == ("ip", "198.51.100.25", "an IPv4 address")
    assert resolve("jane@example.com")[0].kind == "user"
