"""The default data directory is `./trailgrep-data` for the server as it is for the command
line, and a deployment that grew up with the old default `./data` keeps working, with
one line that says so."""

import io
import os
import sqlite3

from server_testlib import SECRET_KEY

from trailgrep.cli import context as cli_context
from trailgrep.server import config as server_config
from trailgrep.server.config import load_config
from trailgrep.server.main import main


def make_store(folder):
    folder.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(folder / "trailgrep.db"))
    conn.execute("CREATE TABLE IF NOT EXISTS marker (id INTEGER)")
    conn.commit()
    conn.close()


def test_the_server_and_the_command_line_share_one_default(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert server_config.DEFAULT_DATA_DIR == "trailgrep-data"
    assert os.path.normpath(cli_context.DEFAULT_DATA_DIR) == server_config.DEFAULT_DATA_DIR
    config = load_config({})
    assert config["data_dir"] == str(tmp_path / "trailgrep-data")
    assert config.sources["data_dir"] == "default" and config.notices == []
    assert os.path.abspath(cli_context.DEFAULT_DATA_DIR) == config["data_dir"]


def test_the_spec_names_the_same_default():
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    with open(os.path.join(root, "docs", "spec", "cli.md"), encoding="utf-8") as handle:
        assert "default `./trailgrep-data`" in handle.read()


def test_an_existing_data_folder_is_still_read_with_one_notice(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    make_store(tmp_path / "data")
    config = load_config({})
    assert config["data_dir"] == str(tmp_path / "data")
    assert config.db_path == str(tmp_path / "data" / "trailgrep.db")
    assert config["objstore_url"] == "file://" + str(tmp_path / "data" / "objects")
    assert config.sources["data_dir"] == "existing ./data"
    assert len(config.notices) == 1
    notice = config.notices[0]
    assert "\n" not in notice
    assert notice.startswith("Using the existing data directory %s." % (tmp_path / "data"))
    assert "The default is now ./trailgrep-data" in notice
    assert "TRAILGREP_DATA_DIR=%s" % (tmp_path / "data") in notice
    assert not os.path.exists(str(tmp_path / "trailgrep-data"))      # nothing was created


def test_the_new_folder_wins_once_it_holds_a_database(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    make_store(tmp_path / "data")
    make_store(tmp_path / "trailgrep-data")
    config = load_config({})
    assert config["data_dir"] == str(tmp_path / "trailgrep-data") and config.notices == []


def test_a_data_folder_without_a_database_is_not_taken_for_one(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "events.csv").write_text("a,b\n")
    config = load_config({})
    assert config["data_dir"] == str(tmp_path / "trailgrep-data") and config.notices == []


def test_a_configured_data_directory_is_used_as_given(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    make_store(tmp_path / "data")
    for config in (load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "elsewhere")}),
                   load_config({}, overrides={"data_dir": str(tmp_path / "elsewhere")})):
        assert config["data_dir"] == str(tmp_path / "elsewhere") and config.notices == []
    named = load_config({"TRAILGREP_DATA_DIR": str(tmp_path / "data")})     # as the notice says
    assert named["data_dir"] == str(tmp_path / "data") and named.notices == []
    path = tmp_path / "trailgrep.yaml"
    path.write_text("data_dir: %s\n" % (tmp_path / "from-file"))
    assert load_config({}, str(path))["data_dir"] == str(tmp_path / "from-file")


def run(argv, env):
    out = io.StringIO()
    served = []
    code = main(argv, env, out, lambda app, ready: served.append(app) or ready(None))
    return code, out.getvalue(), served


def test_check_and_serve_print_the_notice_once(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    make_store(tmp_path / "data")
    env = {"TRAILGREP_SECRET_KEY": SECRET_KEY}

    code, text, _ = run(["check"], env)
    assert code == 0
    assert text.count("Using the existing data directory") == 1
    assert "Notice: Using the existing data directory %s." % (tmp_path / "data") in text
    assert "  data_dir = %s (existing ./data)" % (tmp_path / "data") in text

    code, text, served = run(["serve"], env)
    assert code == 0 and len(served) == 1
    assert text.count("Using the existing data directory") == 1
    assert "  Notice   Using the existing data directory" in text
    assert served[0].config["data_dir"] == str(tmp_path / "data")
    assert os.path.isfile(str(tmp_path / "data" / "trailgrep.db"))
    assert not os.path.exists(str(tmp_path / "trailgrep-data"))


def test_a_fresh_start_uses_the_new_default_and_says_nothing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, text, served = run(["serve"], {"TRAILGREP_SECRET_KEY": SECRET_KEY})
    assert code == 0 and "Notice" not in text
    assert served[0].config["data_dir"] == str(tmp_path / "trailgrep-data")
    assert os.path.isfile(str(tmp_path / "trailgrep-data" / "trailgrep.db"))
