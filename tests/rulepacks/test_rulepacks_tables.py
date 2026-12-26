"""A shipped rule depends on nothing its pack does not account for: every lookup table a
rule reads is declared by its pack, a pack's own tables are created at install, and a
rule whose table is missing or empty waits instead of failing or matching everything."""

import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.dirname(__file__))

from test_rulepacks_packs import body_of, rule, user, write_pack  # noqa: E402

from trailgrep.api import Router  # noqa: E402
from trailgrep.api.routes import detections, rulepacks  # noqa: E402
from trailgrep.api.testing import FakeApp, call  # noqa: E402
from trailgrep.detect import backtest, packtables  # noqa: E402
from trailgrep.detect import service as detect_service  # noqa: E402
from trailgrep.detect.alerting import iso  # noqa: E402
from trailgrep.detect.rules import validate_rule  # noqa: E402
from trailgrep.rulepacks import packs  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHIPPED = os.path.join(REPO, "rules")
T0 = 1797760800.0
NEW_DOMAIN = "demo.trail.new-domain"


def shipped_packs():
    return [pack["id"] for pack in packs.list_packs(SHIPPED)]


def provided_elsewhere(provider):
    if provider == "builtin":
        from trailgrep.lookups.builtin import BuiltinTables
        return set(BuiltinTables().names())
    from trailgrep.enrich.threatintel import FEEDS
    return set(FEEDS)


@pytest.mark.parametrize("pack_id", shipped_packs())
def test_every_table_a_shipped_rule_reads_is_declared_by_its_pack(pack_id):
    """Fails when a rule is added that reads a lookup table nobody provides."""
    pack = packs.load_pack(pack_id, SHIPPED)
    declared = {table["name"]: table for table in packtables.declared(pack["path"])}
    used = {}
    for doc in pack["rules"]:
        if doc.get("type") == "correlation":
            continue
        parsed = validate_rule(doc).parsed
        for name, _ in packtables.table_refs(parsed):
            used.setdefault(name, []).append(doc["id"])
    missing = {name: ids for name, ids in used.items() if name not in declared}
    assert missing == {}, "declare these under lookup_tables in %s/pack.yaml: %s" % (
        pack_id, missing)
    # Nothing is declared that no rule reads, and what something else provides exists there.
    assert sorted(set(declared) - set(used)) == []
    for name, table in declared.items():
        if table["provided_by"] != "pack":
            assert name in provided_elsewhere(table["provided_by"]), name
        else:
            assert table["key_column"] in table["columns"] and table["fill"]


def test_the_tables_the_shipped_packs_declare():
    found = {pack_id: sorted((table["name"], table["provided_by"])
                             for table in packtables.declared(os.path.join(SHIPPED, pack_id)))
             for pack_id in ("network", "cross-source", "aws")}
    assert found == {"network": [("known_domains", "pack")],
                     "cross-source": [("feodo_tracker", "threat_feed"),
                                      ("tor_exit_nodes", "threat_feed")],
                     "aws": []}


def test_table_references_are_read_from_the_query():
    def refs(query):
        return packtables.table_refs(validate_rule(
            {"id": "a.b.c", "name": "x", "severity": "low", "query": query}).parsed)

    assert refs("_type=app action=login") == []
    assert refs('_type=app src in lookuptable("bad_ips", "ip")') == [("bad_ips", "set")]
    assert refs('let known = lookuptable("known");\n_type=app | stats count() by domain '
                '| join type=anti $known on domain') == [("known", "set")]
    assert refs("_type=app | lookup assets ip output owner") == [("assets", "enrich")]


def test_a_broken_declaration_is_refused(tmp_path):
    def declared(entries):
        folder = tmp_path / "pack"
        folder.mkdir(exist_ok=True)
        (folder / "pack.yaml").write_text(yaml.safe_dump({"id": "demo",
                                                          "lookup_tables": entries}))
        return packtables.declared(str(folder))

    good = {"name": "t", "columns": ["a", "b"], "key_column": "a", "description": "What.",
            "fill": "How."}
    assert declared([good])[0]["provided_by"] == "pack"
    for bad in ([{"columns": ["a"]}], [dict(good, provided_by="magic")],
                [dict(good, key_column="z")], [dict(good, fill="")], [dict(good, columns=[])],
                [good, good], "known_domains"):
        with pytest.raises(packtables.PackTablesError):
            declared(bad)


# --------------------------------------------------------------------------- waiting


def new_domain_rule(**changes):
    doc = rule("new-domain", query='let known = lookuptable("known_domains");\n'
                                   "_type=dns | stats count() as queries by domain "
                                   "| join type=anti $known on domain",
               group_by=["domain"], window="10m", dedup="1h",
               alert={"title": "First lookup of {{ domain }}"})
    doc["tests"] = []
    doc.update(changes)
    return doc


def dns(seconds, domain):
    return {"_time": iso(T0 + seconds), "_type": "dns", "domain": domain, "_id": "d%d" % seconds}


class Env(object):
    def __init__(self, tmp_path, tables=True):
        self.time = T0
        declared = [{"name": "known_domains", "provided_by": "pack", "key_column": "domain",
                     "columns": ["domain", "first_seen"], "description": "Domains seen before.",
                     "fill": "Upload a CSV."}]
        self.root = write_pack(tmp_path / "rules", [rule("deleted"), new_domain_rule()])
        path = os.path.join(self.root, "demo", "pack.yaml")
        with open(path) as handle:
            meta = yaml.safe_load(handle)
        if tables:
            meta["lookup_tables"] = declared
        with open(path, "w") as handle:
            yaml.safe_dump(meta, handle)
        self.app = FakeApp(tmp_path / "data", config={"rules_dir": self.root,
                                                      "data_dir": str(tmp_path / "data")},
                           now=lambda: self.time)
        from trailgrep.lookups import service as lookups
        self.lookups = self.app.services["lookups"] = lookups.create(self.app)
        self.app.engine.create_index("main")
        self.service = detect_service.DetectService(self.app, sleep=lambda seconds: None, lag=0)
        self.app.services["detect"] = self.service
        self.router = Router()
        rulepacks.register(self.router)
        detections.register(self.router)
        self._users = {}

    def call(self, method, url, body=None, role=None, status=200):
        if role and role not in self._users:
            self._users[role] = user(self.app, role)
        response = call(self.app, self.router, method, url, body,
                        principal=self._users.get(role))
        found = body_of(response)
        assert response.status == status, (response.status, found)
        return found["error"] if status >= 400 else found

    def tick(self, seconds):
        self.time = T0 + seconds + 1
        return sorted((d["rule_id"], d["group"]["domain"])
                      for d in self.service.tick(T0 + seconds)
                      if d["rule_id"] == NEW_DOMAIN and not d["suppressed"])


def test_installing_a_pack_creates_its_tables_and_the_rule_waits_until_they_have_rows(tmp_path):
    env = Env(tmp_path)
    done = env.call("POST", "/v1/rule-packs/demo/install", {"status": "active"})
    assert done["lookup_tables"] == {"created": ["known_domains"], "existing": [],
                                     "waiting": [], "errors": []}
    info = env.lookups.info("known_domains")
    assert info["rows"] == 0 and info["columns"] == ["domain", "first_seen"]
    assert info["key_column"] == "domain" and "Upload a CSV." in info["description"]
    pack = env.call("GET", "/v1/rule-packs/demo")
    assert [(table["name"], table["state"]) for table in pack["lookup_tables"]] == [
        ("known_domains", "empty")]
    # Events arrive. With an empty table every domain would be new; the rule waits.
    env.app.engine.add("main", [dns(30, "example.com"), dns(40, "example.org")])
    assert env.tick(60) == []
    page = env.call("GET", "/v1/rules/" + NEW_DOMAIN)
    assert page["last_error"] is None and page["errors_24h"] == 0
    assert page["waiting"]["tables"] == [{"name": "known_domains", "state": "empty"}]
    assert "`known_domains` is empty" in page["waiting"]["note"]
    assert page["waiting"]["since"] == iso(T0 + 60)
    health = env.call("GET", "/v1/rules/health")
    assert health["counts"]["waiting"] == 1 and health["counts"]["errors"] == 0
    waiting = [row for row in health["items"] if row["rule_id"] == NEW_DOMAIN][0]
    assert waiting["waiting"]["tables"][0]["state"] == "empty" and waiting["last_error"] is None
    # The other rule of the pack is not held up.
    assert [row["waiting"] for row in health["items"] if row["rule_id"] != NEW_DOMAIN] == [None]
    # Once the table has rows the rule runs by itself, and only the unknown domain alerts.
    env.lookups.put("known_domains", b"domain,first_seen\nexample.com,2026-06-01\n",
                    format="csv")
    env.app.engine.add("main", [dns(130, "example.com"), dns(140, "example.net")])
    assert env.tick(180) == [(NEW_DOMAIN, "example.net"), (NEW_DOMAIN, "example.org")]
    assert env.call("GET", "/v1/rules/" + NEW_DOMAIN)["waiting"] is None
    # Installing again leaves the table, and its rows, alone.
    again = env.call("POST", "/v1/rule-packs/demo/install", {"status": "active"})
    assert again["lookup_tables"]["existing"] == ["known_domains"]
    assert env.lookups.info("known_domains")["rows"] == 1


def test_a_table_that_does_not_exist_makes_the_rule_wait_not_fail(tmp_path):
    env = Env(tmp_path, tables=False)                 # a pack that forgot to declare it
    done = env.call("POST", "/v1/rule-packs/demo/install", {"status": "active"})
    assert done["lookup_tables"]["created"] == [] and "known_domains" not in env.lookups
    env.app.engine.add("main", [dns(30, "example.com")])
    assert env.tick(60) == []
    page = env.call("GET", "/v1/rules/" + NEW_DOMAIN)
    assert page["last_error"] is None
    assert page["waiting"]["tables"] == [{"name": "known_domains", "state": "missing"}]
    assert "does not exist" in page["waiting"]["note"]
    # A backtest says the same, in its notes, and raises nothing.
    found = env.call("POST", "/v1/rules/%s/backtest" % NEW_DOMAIN,
                     {"start": iso(T0 - 3600), "end": iso(T0 + 3600)})
    assert found["would_raise"] == 0 and found["mode"] == "waiting"
    assert "does not exist" in found["notes"][0]
    hunt = env.call("POST", "/v1/rules/backtest", {"start": iso(T0 - 3600),
                                                   "end": iso(T0 + 3600)})
    row = [item for item in hunt["rules"] if item["rule_id"] == NEW_DOMAIN][0]
    assert row["error"] is None and "does not exist" in row["notes"][0]
    assert hunt["summary"]["rules_failed"] == 0


def test_creating_the_tables_needs_lookups_write(tmp_path):
    env = Env(tmp_path)
    done = env.call("POST", "/v1/rule-packs/demo/install", {}, role="agent")   # rules:write only
    assert done["lookup_tables"]["created"] == [] and "known_domains" not in env.lookups
    assert done["lookup_tables"]["waiting"] == ["known_domains"]
    assert "lookups:write" in done["lookup_tables"]["note"]
    # Someone who may write lookup tables installs it again: now it is made.
    done = env.call("POST", "/v1/rule-packs/demo/install", {}, role="detection_engineer")
    assert done["lookup_tables"]["created"] == ["known_domains"]


def test_a_table_that_only_adds_columns_may_be_empty():
    enrich = validate_rule({"id": "a.b.c", "name": "x", "severity": "low",
                            "query": "_type=app | lookup assets ip output owner"})
    assert packtables.waiting_for(enrich, {"assets": []}) is None
    assert packtables.waiting_for(enrich, {})["tables"] == [{"name": "assets",
                                                             "state": "missing"}]
    as_set = validate_rule({"id": "a.b.c", "name": "x", "severity": "low",
                            "query": '_type=app src in lookuptable("bad", "ip")'})
    assert packtables.waiting_for(as_set, {"bad": []})["tables"][0]["state"] == "empty"
    assert packtables.waiting_for(as_set, {"bad": [{"ip": "203.0.113.9"}]}) is None
    report = backtest(as_set, None, T0, T0 + 600, lookups={})
    assert report["mode"] == "waiting" and report["alerts"] == 0 and report["waiting"]
