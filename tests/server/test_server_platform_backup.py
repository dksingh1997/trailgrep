"""`trailgrep backup` and `trailgrep restore`: a consistent copy of the SQLite files of a data
directory, a manifest with versions and checksums, and a restore that refuses what it
should. Everything runs on temp folders; nothing opens a socket."""

import io
import json
import os
import sqlite3
import tarfile

import pytest
from server_testlib import ADMIN, NOW, SECRET_KEY, Client, make_app

from trailgrep.cli.context import Deps
from trailgrep.cli.main import main as cli_main
from trailgrep.server import backup as engine
from trailgrep.server import restoreaccess
from trailgrep.server.backup import BackupError


def make_db(path, rows=3, version=None, wal=False):
    os.makedirs(os.path.dirname(str(path)), exist_ok=True)
    conn = sqlite3.connect(str(path))
    if wal:
        conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("CREATE TABLE IF NOT EXISTS things (id INTEGER PRIMARY KEY, name TEXT)")
    for number in range(rows):
        conn.execute("INSERT INTO things (name) VALUES (?)", ("thing-%d" % number,))
    if version is not None:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER, name TEXT, "
                     "applied_at REAL)")
        conn.execute("INSERT INTO schema_version VALUES (?, 'made by a test', 0)", (version,))
    conn.commit()
    return conn


def names_of(path):
    conn = sqlite3.connect(str(path))
    try:
        return [row[0] for row in conn.execute("SELECT name FROM things ORDER BY id")]
    finally:
        conn.close()


@pytest.fixture
def data(tmp_path):
    """A data directory with three databases, one of them in a folder, and other files."""
    folder = tmp_path / "data"
    make_db(folder / "trailgrep.db", 3, version=2).close()
    make_db(folder / "detect.db", 5).close()
    make_db(folder / "reports" / "reports.db", 1).close()
    (folder / "lookups").mkdir()
    (folder / "lookups" / "assets.csv").write_text("host,owner\nweb-1,team-a\n")
    (folder / "notes.txt").write_text("not a database")
    return folder


def members(path):
    with tarfile.open(str(path)) as archive:
        return sorted(archive.getnames())


# -- backup ------------------------------------------------------------------------------

def test_backup_holds_every_sqlite_file_and_a_manifest(data, tmp_path):
    target = tmp_path / "out" / "trailgrep-backup.tar.gz"
    target.parent.mkdir()
    manifest = engine.backup(str(data), str(target), now=NOW, version="9.9.9")

    assert members(target) == ["databases/detect.db", "databases/reports/reports.db",
                               "databases/trailgrep.db", "manifest.json"]
    assert manifest["format"] == 1 and manifest["product"] == "trailgrep"
    assert manifest["created_at"] == "2026-12-24T10:00:00Z"
    assert manifest["trailgrep_version"] == "9.9.9"
    assert manifest["sqlite_version"] == sqlite3.sqlite_version
    assert manifest["store_schema_version"] == 2
    assert manifest["known_store_schema_version"] == engine.known_schema_version()
    assert [entry["path"] for entry in manifest["databases"]] == [
        "detect.db", "trailgrep.db", "reports/reports.db"]
    for entry in manifest["databases"]:
        assert len(entry["sha256"]) == 64 and entry["bytes"] > 0
        assert entry["integrity"] == "ok"
    assert manifest["not_included"] == {
        "files": 2, "bytes": len("host,owner\nweb-1,team-a\n") + len("not a database")}
    with tarfile.open(str(target)) as archive:
        stored = json.loads(archive.extractfile("manifest.json").read().decode("utf-8"))
    assert stored == manifest
    assert os.stat(str(target)).st_mode & 0o777 == 0o600
    assert sorted(os.listdir(str(target.parent))) == ["trailgrep-backup.tar.gz"]   # no leftovers


def test_a_name_ending_in_tar_is_not_compressed(data, tmp_path):
    target = tmp_path / "plain.tar"
    engine.backup(str(data), str(target), now=NOW)
    with open(str(target), "rb") as handle:
        assert handle.read(2) != b"\x1f\x8b"
    assert engine.verify(str(target)) == []


def test_backup_is_a_snapshot_of_a_database_that_is_open_and_written(tmp_path):
    folder = tmp_path / "data"
    conn = make_db(folder / "trailgrep.db", 2, version=1, wal=True)
    conn.execute("INSERT INTO things (name) VALUES ('committed, still in the write-ahead log')")
    conn.commit()
    conn.execute("INSERT INTO things (name) VALUES ('not committed')")   # a transaction is open
    assert os.path.exists(str(folder / "trailgrep.db-wal"))

    target = tmp_path / "live.tar.gz"
    manifest = engine.backup(str(folder), str(target), now=NOW)
    conn.rollback()
    conn.close()

    assert [entry["path"] for entry in manifest["databases"]] == ["trailgrep.db"]   # no -wal, -shm
    restored = tmp_path / "restored"
    engine.restore(str(target), str(restored))
    assert names_of(restored / "trailgrep.db") == [
        "thing-0", "thing-1", "committed, still in the write-ahead log"]
    assert sorted(os.listdir(str(restored))) == ["trailgrep.db"]


def test_backup_never_holds_the_secret_key(tmp_path):
    app = make_app(tmp_path)
    try:
        assert Client(app).setup().status == 201
        target = tmp_path / "server.tar"
        manifest = engine.backup(app.config["data_dir"], str(target), now=NOW)
    finally:
        app.close()
    with open(str(target), "rb") as handle:
        content = handle.read()
    assert SECRET_KEY.encode("ascii") not in content
    assert "not included" in manifest["secret_key"]
    assert SECRET_KEY not in json.dumps(manifest)
    assert "trailgrep.db" in [entry["path"] for entry in manifest["databases"]]
    assert manifest["store_schema_version"] == engine.known_schema_version()


def test_backup_refuses_a_folder_without_a_store_and_an_existing_file(data, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(BackupError) as caught:
        engine.backup(str(empty), str(tmp_path / "a.tar.gz"))
    assert "holds no trailgrep.db" in str(caught.value)
    with pytest.raises(BackupError) as caught:
        engine.backup(str(tmp_path / "missing"), str(tmp_path / "a.tar.gz"))
    assert "does not exist" in str(caught.value)

    target = tmp_path / "b.tar.gz"
    target.write_text("something else")
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(target))
    assert "exists already" in str(caught.value) and "--force" in str(caught.value)
    assert target.read_text() == "something else"
    engine.backup(str(data), str(target), force=True)
    assert engine.verify(str(target)) == []
    with pytest.raises(BackupError) as caught:
        engine.backup(str(data), str(tmp_path))
    assert "is a folder" in str(caught.value)


def test_an_earlier_restore_folder_is_not_backed_up_again(data, tmp_path):
    make_db(data / "replaced-20261224T100000Z" / "trailgrep.db", 1).close()
    manifest = engine.backup(str(data), str(tmp_path / "c.tar.gz"))
    assert [entry["path"] for entry in manifest["databases"]] == [
        "detect.db", "trailgrep.db", "reports/reports.db"]


# -- restore -----------------------------------------------------------------------------

def test_restore_into_an_empty_folder_gives_the_same_databases(data, tmp_path):
    target = tmp_path / "d.tar.gz"
    manifest = engine.backup(str(data), str(target), now=NOW)
    restored = tmp_path / "new" / "data"            # does not exist yet
    found = engine.restore(str(target), str(restored))

    assert found["restored"] == ["detect.db", "trailgrep.db", "reports/reports.db"]
    assert found["replaced_into"] is None
    assert names_of(restored / "trailgrep.db") == ["thing-0", "thing-1", "thing-2"]
    assert len(names_of(restored / "detect.db")) == 5
    assert names_of(restored / "reports" / "reports.db") == ["thing-0"]
    for entry in manifest["databases"]:
        assert engine._sha256(str(restored / entry["path"])) == entry["sha256"]
    assert not [name for name in os.listdir(str(restored)) if name.startswith(".trailgrep-")]


def test_restore_never_overwrites_a_data_directory_without_force(data, tmp_path):
    target = tmp_path / "e.tar.gz"
    engine.backup(str(data), str(target), now=NOW)
    other = tmp_path / "other"
    make_db(other / "trailgrep.db", 7, version=1).close()
    before = names_of(other / "trailgrep.db")

    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(other))
    assert "is not empty" in str(caught.value) and "--force" in str(caught.value)
    assert names_of(other / "trailgrep.db") == before
    assert sorted(os.listdir(str(other))) == ["trailgrep.db"]

    only_a_note = tmp_path / "note"
    only_a_note.mkdir()
    (only_a_note / "readme.txt").write_text("mine")
    with pytest.raises(BackupError):
        engine.restore(str(target), str(only_a_note))
    assert sorted(os.listdir(str(only_a_note))) == ["readme.txt"]


def test_restore_with_force_keeps_what_it_replaces(data, tmp_path):
    target = tmp_path / "f.tar.gz"
    engine.backup(str(data), str(target), now=NOW)
    other = tmp_path / "other"
    conn = make_db(other / "trailgrep.db", 7, version=1, wal=True)
    conn.execute("INSERT INTO things (name) VALUES ('in the old write-ahead log')")
    conn.commit()
    (other / "keep.txt").write_text("untouched")
    assert os.path.exists(str(other / "trailgrep.db-wal"))

    found = engine.restore(str(target), str(other), force=True, now=NOW)
    conn.close()

    aside = other / "replaced-20261224T100000Z"
    assert found["replaced_into"] == str(aside)
    assert "trailgrep.db" in os.listdir(str(aside)) and "trailgrep.db-wal" in os.listdir(str(aside))
    assert not os.path.exists(str(other / "trailgrep.db-wal"))     # an old log would corrupt it
    assert names_of(other / "trailgrep.db") == ["thing-0", "thing-1", "thing-2"]
    assert (other / "keep.txt").read_text() == "untouched"


def test_restore_refuses_a_newer_store_schema(tmp_path):
    folder = tmp_path / "data"
    newest = engine.known_schema_version()
    make_db(folder / "trailgrep.db", 1, version=newest + 3).close()
    target = tmp_path / "g.tar.gz"
    manifest = engine.backup(str(folder), str(target))
    assert manifest["store_schema_version"] == newest + 3

    restored = tmp_path / "restored"
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(restored))
    message = str(caught.value)
    assert "schema version %d" % (newest + 3) in message and "Upgrade Trailgrep" in message
    assert not os.path.exists(str(restored))
    # The same build restores it once it knows that version.
    engine.restore(str(target), str(restored), known_version=lambda: newest + 3)
    assert os.path.isfile(str(restored / "trailgrep.db"))


def rewrite(source, target, change):
    """Copy a backup, letting `change(name, data)` replace or drop (None) each member."""
    with tarfile.open(str(source)) as old, tarfile.open(str(target), "w:gz") as new:
        for member in old.getmembers():
            content = change(member.name, old.extractfile(member).read())
            if content is None:
                continue
            info = tarfile.TarInfo(member.name)
            info.size = len(content)
            new.addfile(info, io.BytesIO(content))


def test_restore_trusts_the_database_not_only_the_manifest_for_the_schema(tmp_path):
    folder = tmp_path / "data"
    newest = engine.known_schema_version()
    make_db(folder / "trailgrep.db", 1, version=newest + 1).close()
    honest = tmp_path / "h.tar.gz"
    engine.backup(str(folder), str(honest))

    def lower(name, content):
        if name != "manifest.json":
            return content
        manifest = json.loads(content.decode("utf-8"))
        manifest["store_schema_version"] = 1
        return json.dumps(manifest).encode("utf-8")

    edited = tmp_path / "edited.tar.gz"
    rewrite(honest, edited, lower)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(edited), str(tmp_path / "restored"))
    assert "Upgrade Trailgrep" in str(caught.value)
    assert os.listdir(str(tmp_path / "restored")) == []


def test_restore_checks_checksums_before_it_writes(data, tmp_path):
    good = tmp_path / "i.tar.gz"
    engine.backup(str(data), str(good))

    def damage(name, content):
        return content[:-20] + b"x" * 20 if name == "databases/detect.db" else content

    bad = tmp_path / "bad.tar.gz"
    rewrite(good, bad, damage)
    assert any("does not match its checksum" in problem for problem in engine.verify(str(bad)))
    restored = tmp_path / "restored"
    with pytest.raises(BackupError) as caught:
        engine.restore(str(bad), str(restored))
    assert "does not match its checksum" in str(caught.value)
    assert os.listdir(str(restored)) == []

    gone = tmp_path / "gone.tar.gz"
    rewrite(good, gone, lambda name, content: None if name == "databases/trailgrep.db" else content)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(gone), str(tmp_path / "restored-2"))
    assert "is not in the backup" in str(caught.value)


def test_restore_refuses_files_that_are_not_backups(data, tmp_path):
    text = tmp_path / "notes.tar.gz"
    text.write_text("hello")
    with pytest.raises(BackupError) as caught:
        engine.restore(str(text), str(tmp_path / "r1"))
    assert "is not a Trailgrep backup" in str(caught.value)
    with pytest.raises(BackupError) as caught:
        engine.restore(str(tmp_path / "nothing.tar.gz"), str(tmp_path / "r1"))
    assert "There is no backup file" in str(caught.value)

    good = tmp_path / "j.tar.gz"
    engine.backup(str(data), str(good))

    def newer_format(name, content):
        if name != "manifest.json":
            return content
        manifest = json.loads(content.decode("utf-8"))
        manifest["format"] = 99
        return json.dumps(manifest).encode("utf-8")

    def escaping(name, content):
        if name != "manifest.json":
            return content
        manifest = json.loads(content.decode("utf-8"))
        manifest["databases"][0]["path"] = "../outside.db"
        return json.dumps(manifest).encode("utf-8")

    for change, words in ((newer_format, "written by a newer Trailgrep"),
                          (escaping, "unsafe path")):
        edited = tmp_path / "edited.tar.gz"
        rewrite(good, edited, change)
        with pytest.raises(BackupError) as caught:
            engine.restore(str(edited), str(tmp_path / "r2"))
        assert words in str(caught.value)
    assert not os.path.exists(str(tmp_path / "outside.db"))
    assert not os.path.exists(str(tmp_path / "r2"))


@pytest.mark.parametrize("name", ["/etc/x.db", "a/../../b.db", "", "a//b.db", "c:\\x.db", "./a.db"])
def test_unsafe_member_names(name):
    assert engine._safe_name(name) is False
    assert engine._safe_name("reports/reports.db") is True


# -- a server's state survives the round trip ---------------------------------------------

def test_a_server_restored_from_its_backup_knows_its_users(tmp_path):
    first = make_app(tmp_path / "one")
    try:
        client = Client(first)
        assert client.setup().status == 201
        assert client.post("/v1/roles", {"name": "night-shift", "permissions": ["query:run"]}
                           ).status == 201
        target = tmp_path / "server.tar.gz"
        engine.backup(first.config["data_dir"], str(target), now=NOW)
    finally:
        first.close()

    engine.restore(str(target), str(tmp_path / "two" / "data"))
    second = make_app(tmp_path / "two")
    try:
        client = Client(second)
        # The second machine had no store to compare the backup with: the account is
        # known, and waits until an administrator releases the accounts of the backup.
        held = client.login(ADMIN)
        assert held.status == 401
        assert held.json_body()["error"]["code"] == "credentials_held"
        restoreaccess.acknowledge(second.store)
        assert client.login(ADMIN).status == 200
        roles = client.get("/v1/roles").json_body()
        assert "night-shift" in [role["name"] for role in roles["items"]]
    finally:
        second.close()


# -- the command line ----------------------------------------------------------------------

def run(tmp_path, *argv, **env):
    out, err = io.StringIO(), io.StringIO()
    variables = {"TRAILGREP_SECRET_KEY": SECRET_KEY}
    variables.update(env)
    code = cli_main(list(argv), env=variables, stdout=out, stderr=err, stdin=io.StringIO(""),
                    deps=Deps(clock=lambda: float(NOW)))
    return code, out.getvalue(), err.getvalue()


def test_cli_backup_then_restore(data, tmp_path):
    target = tmp_path / "cli.tar.gz"
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(target))
    assert code == 0 and err == "", err
    assert "Backup written to %s" % target in out
    assert "trailgrep.db" in out and "detect.db" in out
    assert "Not in the backup: the secret key" in out
    assert "2 other files" in out

    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(target))
    assert code == 1 and "exists already" in err and out == ""

    code, out, err = run(tmp_path, "restore", str(target), "--check")
    assert code == 0 and "is complete" in out

    restored = tmp_path / "restored"
    code, out, err = run(tmp_path, "--data-dir", str(restored), "restore", str(target))
    assert code == 0 and err == "", err
    assert "Restored 3 databases into %s" % restored in out
    assert names_of(restored / "trailgrep.db") == ["thing-0", "thing-1", "thing-2"]

    code, out, err = run(tmp_path, "--data-dir", str(restored), "restore", str(target))
    assert code == 1 and "is not empty" in err
    code, out, err = run(tmp_path, "--data-dir", str(restored), "--json", "restore",
                         str(target), "--force")
    assert code == 0, err
    shown = json.loads(out)
    assert shown["restored"] == ["detect.db", "trailgrep.db", "reports/reports.db"]
    assert shown["replaced_into"].startswith(str(restored / "replaced-"))


def test_cli_backup_json_and_remote_refusal(data, tmp_path):
    target = tmp_path / "json.tar.gz"
    code, out, err = run(tmp_path, "--data-dir", str(data), "--json", "backup", str(target))
    assert code == 0, err
    shown = json.loads(out)
    assert shown["file"] == str(target) and shown["created_at"] == "2026-12-24T10:00:00Z"

    code, out, err = run(tmp_path, "--api-url", "https://trailgrep.example.com", "backup",
                         str(tmp_path / "remote.tar.gz"))
    assert code == 2 and "works on a data directory" in err
    assert not os.path.exists(str(tmp_path / "remote.tar.gz"))
    code, out, err = run(tmp_path, "restore", str(target), TRAILGREP_API_URL="https://trailgrep.example.com")
    assert code == 2 and "works on a data directory" in err


def test_cli_check_reports_a_damaged_backup(data, tmp_path):
    good = tmp_path / "k.tar.gz"
    engine.backup(str(data), str(good))
    bad = tmp_path / "bad.tar.gz"
    rewrite(good, bad, lambda name, content:
            content[:-8] + b"y" * 8 if name == "databases/trailgrep.db" else content)
    code, out, err = run(tmp_path, "restore", str(bad), "--check")
    assert code == 1 and "does not match its checksum" in err


# -- the files other services keep beside the store ---------------------------------------

def test_the_detection_state_file_is_in_the_backup_and_comes_back(tmp_path):
    """`<data_dir>/detect.db` holds what detection keeps outside the store: where each
    rule's schedule stands, every kept version of a rule, tuning overrides and
    maintenance windows. Losing it on a restore would re-run or skip windows and forget
    who tuned what, so the backup must carry it. The file is written by the real
    `DetectState` on a running app and read back from a restored data directory."""
    from trailgrep.detect.state import FILE_NAME, open_state
    first = make_app(tmp_path / "one")
    rule_id = "aws.iam.backdoor-user-created"
    try:
        state = open_state(first)
        path = os.path.join(first.config["data_dir"], FILE_NAME)
        assert FILE_NAME == "detect.db" and os.path.isfile(path)
        state.save_slots({rule_id: 1798106400}, now=NOW)
        state.record_version(rule_id, {"id": rule_id, "severity": "high", "window": "30m"},
                             store_version=1, at="2026-12-24T09:00:00Z", by="usr_ann",
                             change="create")
        state.record_version(rule_id, {"id": rule_id, "severity": "critical",
                                       "window": "30m"},
                             store_version=2, at="2026-12-24T09:30:00Z", by="usr_ann")
        state.set_override(rule_id, {"severity": "medium"}, at="2026-12-24T09:40:00Z",
                           by="usr_bob")
        window = state.add_window("rule", rule_id, NOW, NOW + 3600, reason="change freeze",
                                  by="usr_bob", at="2026-12-24T09:45:00Z")
        target = tmp_path / "with-detect.tar.gz"
        manifest = engine.backup(first.config["data_dir"], str(target), now=NOW)
        state.close()
    finally:
        first.close()

    listed = dict((entry["path"], entry) for entry in manifest["databases"])
    assert {"trailgrep.db", "detect.db"} <= set(listed)
    assert listed["detect.db"]["bytes"] > 0 and len(listed["detect.db"]["sha256"]) == 64
    assert "databases/detect.db" in members(str(target))
    assert engine.verify(str(target)) == []

    restored = tmp_path / "two" / "data"
    engine.restore(str(target), str(restored))
    second = make_app(tmp_path / "two")
    try:
        again = open_state(second)
        assert again.last_slots() == {rule_id: 1798106400}
        versions = again.versions(rule_id, bodies=True)
        assert [(item["version"], item["store_version"], item["by"], item["body"]["severity"])
                for item in versions] == [(2, 2, "usr_ann", "critical"),
                                          (1, 1, "usr_ann", "high")]      # newest first
        assert again.override(rule_id) == {"severity": "medium",
                                           "at": "2026-12-24T09:40:00Z", "by": "usr_bob"}
        assert [(item["id"], item["reason"], item["end"])
                for item in again.windows("rule", rule_id)] == [
            (window["id"], "change freeze", NOW + 3600)]
        again.close()
    finally:
        second.close()


def test_every_service_file_beside_the_store_is_found(tmp_path):
    """The backup takes whatever SQLite file is in the data directory, so a service
    that keeps its own file needs no entry in a list: `detect.db`, `reports.db` and
    `connections.db` today."""
    data = tmp_path / "data"
    data.mkdir()
    for name in ("trailgrep.db", "detect.db", "reports.db", "connections.db"):
        make_db(str(data / name))
    found, skipped = engine.find_databases(str(data))
    assert sorted(found) == ["connections.db", "detect.db", "reports.db", "trailgrep.db"]
    assert skipped == {"bytes": 0, "files": 0}


# -- the index prefix of the deployment in the engine ---------------------------------------

def test_the_manifest_says_which_index_prefix_the_deployment_has(data, tmp_path, monkeypatch):
    import trailgrep.engine
    from trailgrep.cli.commands import backup as command
    assert command.DEFAULT_PREFIX == trailgrep.engine.DEFAULT_INDEX_PREFIX
    assert engine.current_index_prefix() == trailgrep.engine.INDEX_PREFIX

    plain = engine.backup(str(data), str(tmp_path / "plain.tar.gz"), now=NOW)
    assert plain["engine_index_prefix"] == trailgrep.engine.INDEX_PREFIX
    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", "qs3-")
    other = engine.backup(str(data), str(tmp_path / "other.tar.gz"), now=NOW)
    assert other["engine_index_prefix"] == "qs3-"
    assert engine.read_manifest(str(tmp_path / "other.tar.gz"))["engine_index_prefix"] == "qs3-"
    given = engine.backup(str(data), str(tmp_path / "given.tar.gz"), now=NOW,
                          index_prefix="acme-prod-")
    assert given["engine_index_prefix"] == "acme-prod-"


def test_restore_under_another_index_prefix_is_refused_without_force(data, tmp_path):
    target = tmp_path / "acme.tar.gz"
    engine.backup(str(data), str(target), now=NOW, index_prefix="acme-prod-")
    restored = tmp_path / "restored"
    with pytest.raises(BackupError) as caught:
        engine.restore(str(target), str(restored), index_prefix="qs3-")
    text = str(caught.value)
    assert "acme-prod-<name>" in text and "this environment says qs3-" in text
    assert "TRAILGREP_ENGINE_INDEX_PREFIX=acme-prod-" in text and "--force" in text
    assert "Nothing was restored" in text and not restored.exists()

    # The same prefix: restored, and nothing is said.
    found = engine.restore(str(target), str(restored), index_prefix="acme-prod-")
    assert found["index_prefix_differs"] is None
    assert names_of(restored / "trailgrep.db") == ["thing-0", "thing-1", "thing-2"]

    # Another prefix with force: restored, and the result says that they differ.
    forced = tmp_path / "forced"
    found = engine.restore(str(target), str(forced), force=True, index_prefix="qs3-")
    assert found["index_prefix_differs"] == {"backup": "acme-prod-", "here": "qs3-"}
    assert found["restored"] == ["detect.db", "trailgrep.db", "reports/reports.db"]


def test_a_backup_made_before_the_prefix_was_recorded_still_restores(data, tmp_path):
    good = tmp_path / "new.tar.gz"
    engine.backup(str(data), str(good), now=NOW)

    def without_prefix(name, content):
        if name != "manifest.json":
            return content
        manifest = json.loads(content.decode("utf-8"))
        del manifest["engine_index_prefix"]
        return json.dumps(manifest).encode("utf-8")

    old = tmp_path / "old.tar.gz"
    rewrite(good, old, without_prefix)
    assert engine.prefix_difference(engine.read_manifest(str(old)), "qs3-") is None
    found = engine.restore(str(old), str(tmp_path / "restored"), index_prefix="qs3-")
    assert found["index_prefix_differs"] is None and len(found["restored"]) == 3


def test_cli_names_the_prefix_and_warns_when_it_differs(data, tmp_path, monkeypatch):
    import trailgrep.engine
    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", "acme-prod-")
    target = tmp_path / "acme.tar.gz"
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(target))
    assert code == 0 and err == "", err
    assert "Index prefix acme-prod-" in out
    assert "TRAILGREP_ENGINE_INDEX_PREFIX=acme-prod-" in out

    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", "qs3-")
    code, out, err = run(tmp_path, "restore", str(target), "--check")
    assert code == 0 and "is complete" in out
    assert "Warning: the backup was made under the index prefix acme-prod-" in out
    code, out, err = run(tmp_path, "--json", "restore", str(target), "--check")
    assert json.loads(out)["index_prefix_differs"] == {"backup": "acme-prod-", "here": "qs3-"}

    restored = tmp_path / "restored"
    code, out, err = run(tmp_path, "--data-dir", str(restored), "restore", str(target))
    assert code == 1 and out == "" and not restored.exists()
    assert "this environment says qs3-" in err and "--force" in err
    code, out, err = run(tmp_path, "--data-dir", str(restored), "restore", str(target),
                         "--force")
    assert code == 0, err
    assert "Restored 3 databases" in out and "Warning: the backup was made under" in out


def test_a_backup_under_the_default_prefix_says_nothing_about_it(data, tmp_path, monkeypatch):
    import trailgrep.engine
    monkeypatch.setattr(trailgrep.engine, "INDEX_PREFIX", trailgrep.engine.DEFAULT_INDEX_PREFIX)
    target = tmp_path / "plain.tar.gz"
    code, out, err = run(tmp_path, "--data-dir", str(data), "backup", str(target))
    assert code == 0 and "Index prefix" not in out
    code, out, err = run(tmp_path, "--data-dir", str(tmp_path / "restored"), "restore",
                         str(target))
    assert code == 0 and "Warning" not in out and "Index prefix" not in out


def test_periodic_backup_checks_target_and_survives_a_failed_generation(data, tmp_path,
                                                                         monkeypatch):
    target = tmp_path / "warm.tar.gz"
    args = ["--data-dir", str(data), "backup", str(target), "--every", "30"]
    assert run(tmp_path, *args)[0] == 2
    assert run(tmp_path, *args, "--force", "--every", "0")[0] == 2
    assert run(tmp_path, "backup", str(data / "copy"), "--data-dir", str(data),
               "--force", "--every", "30")[0] == 2
    times, copies = [], []
    check = engine.verify

    def verify(path):
        if len(times) == 1:
            return ["interrupted archive"]
        return check(path)

    def sleep(seconds):
        times.append(seconds)
        assert check(str(target)) == []
        copies.append(target.read_bytes())
        if len(times) == 1:
            with sqlite3.connect(str(data / "trailgrep.db")) as db:
                db.execute("INSERT INTO things(name) VALUES ('after')")
        if len(times) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(engine, "verify", verify)
    err = io.StringIO()
    cli_main(args + ["--force"], env={}, stdout=io.StringIO(), stderr=err,
             stdin=io.StringIO(""), deps=Deps(clock=lambda: NOW + sum(times), sleep=sleep))
    assert times == [30, 30, 30]
    assert "interrupted archive" in err.getvalue()
    assert copies[0] == copies[1] and copies[2] != copies[1]
    destination = tmp_path / "recovered"
    engine.restore(str(target), str(destination))
    assert names_of(destination / "trailgrep.db")[-1] == "after"
