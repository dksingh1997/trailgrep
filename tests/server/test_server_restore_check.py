"""`restore --check` calls a backup complete only when `restore` would take it.

The check ran the checksums and the integrity checks, and `restore` alone compared the
store schema with what this build can open and looked for a database to restore. So
the check said "complete" for a backup of a newer release, and for a manifest that
named no database, and the restore of the same file then refused it. Both read one
list of refusals now.
"""

import json
import os

import pytest
from server_testlib import NOW
from test_server_platform_backup import (  # noqa: F401 - `data` is a fixture
    data, make_db, names_of, rewrite, run)

from trailgrep.server import backup as engine
from trailgrep.server.backup import BackupError


def edited(change):
    """For `rewrite`: let `change(manifest)` alter the manifest of a backup."""
    def apply(name, content):
        if name != "manifest.json":
            return content
        manifest = json.loads(content.decode("utf-8"))
        change(manifest)
        return json.dumps(manifest).encode("utf-8")
    return apply


def of_a_newer_release(tmp_path, ahead=1):
    folder = tmp_path / "newer"
    make_db(folder / "trailgrep.db", 2, version=engine.known_schema_version() + ahead).close()
    target = tmp_path / "from-a-newer-release.tar.gz"
    engine.backup(str(folder), str(target), now=NOW)
    return target


def restores(target, tmp_path, name):
    """Whether `restore` takes the file into an empty folder, and what it said if not."""
    into = tmp_path / name
    try:
        engine.restore(str(target), str(into))
    except BackupError as err:
        assert not into.exists() or os.listdir(str(into)) == []
        return False, str(err)
    return True, ""


# -- the reported shape -------------------------------------------------------------------

def test_the_check_does_not_say_complete_for_a_backup_of_a_newer_release(tmp_path):
    target = of_a_newer_release(tmp_path)
    newer, known = engine.known_schema_version() + 1, engine.known_schema_version()
    check_code, check_out, check_err = run(tmp_path, "restore", str(target), "--check")
    code, out, err = run(tmp_path, "--data-dir", str(tmp_path / "new"), "restore", str(target))
    assert code == 1 and "Nothing was restored" in err              # the restore refuses
    assert check_code == 1 and "is complete" not in check_out
    assert "cannot be used" in check_err
    assert "holds store schema version %d, and this build of Trailgrep knows version %d" % (
        newer, known) in check_err
    assert "A restore with this build refuses it" in check_err and "Upgrade Trailgrep" in check_err
    assert "Nothing was restored" not in check_err                  # nothing was asked for
    assert not (tmp_path / "new").exists()


def test_the_backup_of_a_newer_release_is_still_written_and_is_whole(tmp_path):
    """The file is not damaged: `verify` says so, and a backup must not refuse to save a
    data directory because the command is older than the server."""
    target = of_a_newer_release(tmp_path, ahead=3)
    assert engine.verify(str(target)) == []
    problems = engine.check(str(target))
    assert len(problems) == 1 and "refuses it" in problems[0]       # said once, not twice
    assert engine.check(str(target), known_version=lambda: engine.known_schema_version() + 3) == []


def test_the_check_reads_the_schema_from_the_database_as_the_restore_does(tmp_path):
    honest = of_a_newer_release(tmp_path)
    lowered = tmp_path / "lowered.tar.gz"
    rewrite(honest, lowered, edited(lambda manifest: manifest.update(store_schema_version=1)))
    problems = engine.check(str(lowered))
    assert len(problems) == 1 and "holds store schema version %d" % (
        engine.known_schema_version() + 1) in problems[0]
    taken, said = restores(lowered, tmp_path, "r1")
    assert not taken and "Upgrade Trailgrep" in said
    code, out, err = run(tmp_path, "restore", str(lowered), "--check")
    assert code == 1 and "is complete" not in out


def test_a_manifest_that_claims_a_newer_schema_than_the_database_has_is_refused_by_both(
        data, tmp_path):
    good = tmp_path / "good.tar.gz"
    engine.backup(str(data), str(good), now=NOW)
    raised = tmp_path / "raised.tar.gz"
    rewrite(good, raised, edited(lambda manifest: manifest.update(
        store_schema_version=engine.known_schema_version() + 7)))
    assert len(engine.check(str(raised))) == 1
    assert restores(raised, tmp_path, "r2")[0] is False


# -- a file with nothing to restore --------------------------------------------------------

def test_the_check_does_not_say_complete_for_a_manifest_that_names_no_database(data, tmp_path):
    good = tmp_path / "good.tar.gz"
    engine.backup(str(data), str(good), now=NOW)

    def emptied(manifest):
        manifest["databases"] = []
        manifest["databases_found"] = []

    empty = tmp_path / "empty.tar.gz"
    rewrite(good, empty, lambda name, content: (
        None if name.startswith("databases/") else edited(emptied)(name, content)))
    code, out, err = run(tmp_path, "restore", str(empty), "--check")
    assert code == 1 and "is complete" not in out
    assert "holds no database, so there is nothing to restore" in err
    taken, said = restores(empty, tmp_path, "r3")
    assert not taken and "holds no database, so there is nothing to restore" in said


def test_a_backup_without_the_store_is_refused_by_the_check_and_by_the_restore(data, tmp_path):
    good = tmp_path / "good.tar.gz"
    engine.backup(str(data), str(good), now=NOW)

    def storeless(manifest):
        manifest["databases"] = [entry for entry in manifest["databases"]
                                 if entry["path"] != "trailgrep.db"]
        manifest["databases_found"].remove("trailgrep.db")
        manifest["store_schema_version"] = None

    bad = tmp_path / "storeless.tar.gz"
    rewrite(good, bad, lambda name, content: (
        None if name == "databases/trailgrep.db" else edited(storeless)(name, content)))
    code, out, err = run(tmp_path, "restore", str(bad), "--check")
    assert code == 1 and "holds no trailgrep.db" in err
    taken, said = restores(bad, tmp_path, "r4")
    assert not taken and "holds no trailgrep.db" in said and "Nothing was restored" in said
    code, out, err = run(tmp_path, "--data-dir", str(tmp_path / "r5"), "restore", str(bad))
    assert code == 1 and not (tmp_path / "r5").exists()


# -- the check and the restore agree about every file ---------------------------------------

def _good(manifest):
    pass


def _dropped(manifest):
    manifest["databases"] = [entry for entry in manifest["databases"]
                             if entry["path"] != "detect.db"]


def _twice(manifest):
    manifest["databases"].append(dict(manifest["databases"][0]))


def _wrong_sum(manifest):
    manifest["databases"][0]["sha256"] = "0" * 64


def _newer_stated(manifest):
    manifest["store_schema_version"] = engine.known_schema_version() + 1


def _older_stated(manifest):
    manifest["store_schema_version"] = 1


def _before_the_list(manifest):
    manifest.pop("databases_found")


@pytest.mark.parametrize("change,whole", [
    (_good, True), (_older_stated, True), (_before_the_list, True), (_dropped, False),
    (_twice, False), (_wrong_sum, False), (_newer_stated, False)],
    ids=["good", "older", "before-the-list", "dropped", "twice", "wrong-sum", "newer"])
def test_the_check_says_complete_exactly_when_the_restore_takes_the_file(
        data, tmp_path, change, whole):
    good = tmp_path / "good.tar.gz"
    engine.backup(str(data), str(good), now=NOW)
    made = tmp_path / "made.tar.gz"
    rewrite(good, made, edited(change))
    problems = engine.check(str(made))
    code, out, err = run(tmp_path, "restore", str(made), "--check")
    taken, said = restores(made, tmp_path, "into")
    assert (problems == []) is whole and taken is whole, (problems, said)
    assert (code == 0) is whole and ("is complete" in out) is whole
    if whole:
        assert names_of(tmp_path / "into" / "trailgrep.db") == ["thing-0", "thing-1", "thing-2"]


def test_a_member_that_is_missing_or_damaged_is_refused_by_both(data, tmp_path):
    good = tmp_path / "good.tar.gz"
    engine.backup(str(data), str(good), now=NOW)
    for number, change in enumerate((
            lambda name, content: None if name == "databases/detect.db" else content,
            lambda name, content: (content[:-9] + b"z" * 9
                                   if name == "databases/detect.db" else content))):
        bad = tmp_path / ("bad-%d.tar.gz" % number)
        rewrite(good, bad, change)
        assert engine.check(str(bad)) != []
        assert run(tmp_path, "restore", str(bad), "--check")[0] == 1
        assert restores(bad, tmp_path, "bad-%d" % number)[0] is False


# -- what the check prints -------------------------------------------------------------------

def test_the_check_prints_its_problems_as_json_and_fails(tmp_path):
    target = of_a_newer_release(tmp_path)
    code, out, err = run(tmp_path, "--json", "restore", str(target), "--check")
    shown = json.loads(out)
    assert code == 1 and len(shown["problems"]) == 1
    assert "refuses it" in shown["problems"][0] and shown["file"] == str(target)


def test_the_check_says_that_a_restore_refuses_another_index_prefix_here(
        data, tmp_path, monkeypatch):
    """The file is whole, so the check passes; what the restore will do in this
    environment is said beside it."""
    import trailgrep.engine
    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", "acme-prod-")
    target = tmp_path / "acme.tar.gz"
    assert run(tmp_path, "--data-dir", str(data), "backup", str(target))[0] == 0
    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", "qs3-")
    code, out, err = run(tmp_path, "restore", str(target), "--check")
    assert code == 0 and "is complete" in out
    assert ("`trailgrep restore` refuses this backup here, unless "
            "TRAILGREP_ENGINE_INDEX_PREFIX=acme-prod- is set or --force is given.") in out
    code, out, err = run(tmp_path, "--data-dir", str(tmp_path / "r"), "restore", str(target))
    assert code == 1 and "pass --force" in err
    code, out, err = run(tmp_path, "--data-dir", str(tmp_path / "r"), "restore", str(target),
                         "--force")
    assert code == 0 and "refuses this backup here" not in out      # it was restored
    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", "acme-prod-")
    code, out, err = run(tmp_path, "restore", str(target), "--check")
    assert code == 0 and "Warning" not in out
