"""One pack file that is wrong does not take the others with it.

The broken file is left out of what can be used, listed with `status: "invalid"` and the
reason, and everything else keeps working: the list, the other packs' evidence, reports.
"""

import pytest

from trailgrep.api.router import Router
from trailgrep.api.routes import compliance as routes
from trailgrep.api.testing import call
from trailgrep.compliance import packs
from trailgrep.compliance.service import ComplianceService
from trailgrep.reports.runs import RunLog
from trailgrep.reports.service import ReportService
from trailgrep.store import ValidationError
from test_compliance_evidence import make
from test_compliance_packs import FOLDER, GOOD, SHIPPED

LIBRARY_TEXT = ("items:\n  signins:\n    title: Sign-ins\n    type: query\n"
                "    sources: [aws:cloudtrail]\n"
                "    query: ecs.event.action=ConsoleLogin | count\n")
#: A query that is a filter and not a table: the loader refuses it.
BAD = ("id: bad\ntitle: Bad\nframework: None\nversion: '1'\nsummary: A broken pack.\n"
       "controls:\n  - id: A1\n    title: One\n    description: A filter is not a table.\n"
       "    evidence:\n      - id: raw\n        title: Raw events\n        type: query\n"
       "        query: ecs.event.action=ConsoleLogin\n")
BAD_REASON = "pack.bad.yaml: controls.0 (A1).evidence.0.query must end in a table"


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "_evidence.yaml").write_text(LIBRARY_TEXT, encoding="utf-8")
    (tmp_path / "pack.demo.yaml").write_text(GOOD, encoding="utf-8")
    (tmp_path / "pack.bad.yaml").write_text(BAD, encoding="utf-8")
    return tmp_path


@pytest.fixture
def site(folder):
    app = make()
    router = Router()
    routes.register(router)
    app.services["compliance"] = ComplianceService(app, str(folder))
    app.services["reports"] = reports = ReportService(app, transport=lambda sent: None,
                                                      runs=RunLog())
    yield app, router, folder
    reports.stop()


def test_the_loader_skips_the_broken_file_and_says_why(folder):
    assert sorted(packs.load_packs(str(folder))) == ["demo"]
    assert packs.pack_ids(str(folder)) == ["demo"]
    broken = packs.invalid_packs(str(folder))
    assert [(entry["id"], entry["file"], entry["status"]) for entry in broken] == [
        ("bad", "pack.bad.yaml", "invalid")]
    assert broken[0]["reason"].startswith(BAD_REASON)
    with pytest.raises(packs.PackError) as caught:
        packs.get_pack("bad", str(folder))
    assert caught.value.status == 409 and caught.value.code == "invalid_pack"
    assert "The pack bad cannot be used until its file is fixed" in str(caught.value)
    assert BAD_REASON in str(caught.value) and "other packs are not affected" in str(caught.value)
    # fixing the file brings it back without a restart
    (folder / "pack.bad.yaml").write_text(
        BAD.replace("ecs.event.action=ConsoleLogin\n", "ecs.event.action=ConsoleLogin | count\n"),
        encoding="utf-8")
    assert sorted(packs.load_packs(str(folder))) == ["bad", "demo"]
    assert packs.invalid_packs(str(folder)) == []


@pytest.mark.parametrize("name, content, reason", [
    ("pack.yamlish.yaml", b"id: yamlish\ncontrols: [unclosed\n", "is not valid YAML"),
    ("pack.bytes.yaml", b"id: bytes\ntitle: \xff\xfe\n", "pack.bytes.yaml cannot be read"),
    ("pack.empty.yaml", b"", "pack.empty.yaml must be a YAML object."),
    ("pack.demo.yml", GOOD.encode("utf-8"),
     "pack.demo.yml holds the pack demo, which pack.demo.yaml holds too"),
    ("pack.typo.yaml", GOOD.replace("id: demo", "id: typo").replace(
        "use: signins", "use: sign-ins").encode("utf-8"),
     "uses sign-ins, which is not in _evidence.yaml"),
])
def test_every_way_a_file_can_be_wrong_is_one_listed_entry(folder, name, content, reason):
    (folder / name).write_bytes(content)
    assert "demo" in packs.load_packs(str(folder))
    found = {entry["file"]: entry for entry in packs.invalid_packs(str(folder))}
    assert sorted(found) == sorted(["pack.bad.yaml", name])
    assert reason in found[name]["reason"] and "\n" not in found[name]["reason"]


def test_a_shared_item_that_is_wrong_breaks_only_the_packs_that_use_it(folder):
    (folder / "_evidence.yaml").write_text(
        LIBRARY_TEXT + "  broken:\n    title: Broken\n    type: query\n"
                       "    query: ecs.event.action=( | count\n", encoding="utf-8")
    (folder / "pack.uses.yaml").write_text(
        GOOD.replace("id: demo", "id: uses").replace("use: signins", "use: broken"),
        encoding="utf-8")
    assert sorted(packs.load_packs(str(folder))) == ["demo"]      # demo uses the good item
    found = {entry["id"]: entry["reason"] for entry in packs.invalid_packs(str(folder))}
    assert sorted(found) == ["bad", "uses"]
    assert "uses the shared item broken, which is wrong: _evidence.yaml: items.broken.query " \
           "does not parse" in found["uses"]
    # the whole shared file unreadable: every pack that uses it says so, none raises
    (folder / "_evidence.yaml").write_text("items: [not, an, object]\n", encoding="utf-8")
    assert packs.load_packs(str(folder)) == {}
    found = {entry["id"]: entry["reason"] for entry in packs.invalid_packs(str(folder))}
    assert "_evidence.yaml must hold `items`" in found["demo"]


@pytest.mark.parametrize("change, reason", [
    ("    sources: [aws:cloudtrial]\n", "names aws:cloudtrial, which is not a source type"),
    ("    sources: aws:cloudtrail\n", "sources must be a list of texts"),
])
def test_the_source_types_of_an_item_are_checked(folder, change, reason):
    (folder / "_evidence.yaml").write_text(
        LIBRARY_TEXT.replace("    sources: [aws:cloudtrail]\n", change), encoding="utf-8")
    found = {entry["id"]: entry["reason"] for entry in packs.invalid_packs(str(folder))}
    assert reason in found["demo"]
    with pytest.raises(packs.PackError) as caught:
        packs.load_pack_text(GOOD.replace(
            "        source: roles\n", "        source: roles\n        sources: [okta:system]\n"),
            {"signins": {"id": "signins", "title": "S", "type": "query", "why": "",
                         "query": "* | count", "source": None, "limit": 1, "sources": []}})
    assert "sources applies to query items only" in str(caught.value)


def test_the_list_shows_the_broken_pack_and_the_rest_keeps_working(site):
    app, router, _ = site
    answer = call(app, router, "GET", "/v1/compliance/packs")
    assert answer.status == 200
    listed = answer.json_body()
    assert listed["total"] == 2 and listed["invalid"] == 1
    bad, demo = listed["items"]
    assert (bad["id"], bad["status"], bad["file"]) == ("bad", "invalid", "pack.bad.yaml")
    assert bad["reason"].startswith(BAD_REASON)
    assert bad["title"] == "bad" and bad["controls"] == 0 and bad["evidence_items"] == 0
    assert (demo["id"], demo["status"], demo["reason"]) == ("demo", "ok", None)
    assert set(bad) == set(demo)
    # the good pack shows, builds and installs
    assert call(app, router, "GET", "/v1/compliance/packs/demo").json_body()["status"] == "ok"
    built = call(app, router, "GET", "/v1/compliance/packs/demo/evidence")
    assert built.status == 200 and built.json_body()["summary"]["items"] == 3
    assert call(app, router, "POST", "/v1/compliance/packs/demo/install", {}).status == 201


def test_the_broken_pack_says_why_wherever_it_is_asked_for(site):
    app, router, _ = site
    shown = call(app, router, "GET", "/v1/compliance/packs/bad")
    assert shown.status == 200
    body = shown.json_body()
    assert body["status"] == "invalid" and body["reason"].startswith(BAD_REASON)
    assert body["controls"] == [] and body["control_count"] == 0
    # it names no framework, and still says what a pack is not
    assert body["statement"].startswith("This pack collects evidence that can support an "
                                        "audit. It is not an audit opinion")
    assert "not an audit opinion" in call(app, router, "GET",
                                          "/v1/compliance/packs").json_body()["statement"]
    for method, path in (("GET", "/v1/compliance/packs/bad/evidence"),
                         ("POST", "/v1/compliance/packs/bad/evidence"),
                         ("POST", "/v1/compliance/packs/bad/install")):
        refused = call(app, router, method, path, {} if method == "POST" else None)
        assert refused.status == 409, (method, path)
        error = refused.json_body()["error"]
        assert error["code"] == "invalid_pack" and BAD_REASON in error["message"]
    assert app.store.list_all("reports") == []
    missing = call(app, router, "GET", "/v1/compliance/packs/nope")
    assert missing.status == 404 and "The packs are: demo." in missing.json_body()["error"][
        "message"]


def test_a_report_keeps_its_other_sections_when_its_pack_breaks(site):
    app, router, folder = site
    reports = app.services["reports"]
    with pytest.raises(ValidationError) as caught:
        reports.create({"name": "Broken from the start", "schedule": "daily 08:00",
                        "sections": [{"pack": "bad"}]})
    assert "cannot be used until its file is fixed" in str(caught.value)
    assert caught.value.field == "sections.0.pack"
    record = reports.create({"name": "Evidence and a count", "schedule": "daily 08:00",
                             "sections": [{"title": "Demo", "pack": "demo"},
                                          {"title": "Events", "query": "* | count",
                                           "kind": "stat"}]})
    (folder / "pack.demo.yaml").write_text(GOOD.replace("source: roles", "source: nothing"),
                                           encoding="utf-8")
    from test_compliance_evidence import request
    run = reports.run_now(request(app), record.id)
    assert run["status"] == "failed" and "Demo: The pack demo cannot be used" in run["error"]
    page = reports.download(record.id, run["id"])[2].decode("utf-8")
    assert "This section could not be run: The pack demo cannot be used" in page
    assert '<div class="stat-value">' in page                # the other section still ran


def test_the_shipped_folder_has_no_broken_file():
    assert packs.invalid_packs(FOLDER) == []
    assert len(packs.load_packs(FOLDER)) == len(SHIPPED) == 8
