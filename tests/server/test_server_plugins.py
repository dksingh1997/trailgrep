"""The `plugins` setting, and where a deployment's plugins are loaded: when the settings
are read, when the app is built, in the command line and in an ingest worker process."""

import io
import os
import subprocess
import sys
import textwrap

import pytest

from trailgrep.core.plugins import loaded_plugins
from trailgrep.server import config
from trailgrep.server.config import ConfigError, load_config

SRC = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "..", "src"))


@pytest.fixture()
def folder(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(tmp_path))
    return tmp_path


def _module(folder, name, body):
    (folder / (name + ".py")).write_text(textwrap.dedent(body), encoding="utf-8")
    return name


def test_the_setting_takes_names_with_commas_or_a_list_and_keeps_each_once(folder):
    one = _module(folder, "tgp_cfg_one", "X = 1\n")
    two = _module(folder, "tgp_cfg_two", "X = 2\n")
    loaded = load_config({"TRAILGREP_PLUGINS": " %s , %s,%s " % (one, two, one)})
    assert loaded["plugins"] == "%s,%s" % (one, two)
    assert loaded.sources["plugins"] == "TRAILGREP_PLUGINS"
    assert load_config({}, overrides={"plugins": [two, one]})["plugins"] == "%s,%s" % (two, one)
    assert load_config({})["plugins"] is None
    assert one in loaded_plugins() and two in loaded_plugins()


def test_the_environment_wins_over_the_file(folder, tmp_path):
    in_file = _module(folder, "tgp_cfg_file", "X = 1\n")
    in_env = _module(folder, "tgp_cfg_env", "X = 1\n")
    path = tmp_path / "trailgrep.yaml"
    path.write_text("plugins:\n  - %s\n" % in_file, encoding="utf-8")
    assert load_config({}, str(path))["plugins"] == in_file
    assert load_config({"TRAILGREP_PLUGINS": in_env}, str(path))["plugins"] == in_env


@pytest.mark.parametrize("value", ["/tmp/evil.py", "os;system", "a..b", "a:b:c", "1abc"])
def test_a_name_that_is_not_a_module_name_is_a_problem_and_nothing_is_imported(value):
    with pytest.raises(ConfigError) as raised:
        load_config({"TRAILGREP_PLUGINS": value})
    assert "is not a module name" in str(raised.value)


def test_a_plugin_that_cannot_be_loaded_is_a_problem_of_the_settings(folder):
    broken = _module(folder, "tgp_cfg_broken", "raise RuntimeError('no licence file')\n")
    with pytest.raises(ConfigError) as raised:
        load_config({"TRAILGREP_PLUGINS": "tgp_cfg_missing"})
    assert "the plugin tgp_cfg_missing could not be imported" in str(raised.value)
    with pytest.raises(ConfigError) as raised:
        load_config({"TRAILGREP_PLUGINS": broken})
    assert "no licence file" in str(raised.value)


def test_a_plugin_is_loaded_before_the_other_settings_are_checked(folder):
    """So a plugin can add what a setting names: a search engine under a short name and
    an object store scheme."""
    name = _module(folder, "tgp_cfg_parts", """
        from trailgrep.engine import register_provider
        from trailgrep.engine.fake import FakeEngine
        from trailgrep.objstore import LocalStore, register_scheme


        def setup():
            register_provider("tgpsearch", lambda url, **options: FakeEngine(),
                              "http://127.0.0.1:9999", "Tgp Search")
            register_scheme("tgpstore", lambda url: LocalStore("/tmp"))
    """)
    with pytest.raises(ConfigError):
        load_config({"TRAILGREP_ENGINE": "tgpsearch"})
    with pytest.raises(ConfigError):
        load_config({"TRAILGREP_OBJSTORE_URL": "tgpstore://bucket/prefix"})
    try:
        loaded = load_config({"TRAILGREP_PLUGINS": name, "TRAILGREP_ENGINE": "tgpsearch",
                              "TRAILGREP_OBJSTORE_URL": "tgpstore://bucket/prefix"})
        assert loaded["engine"] == "tgpsearch"
        assert loaded["engine_url"] == "http://127.0.0.1:9999"
        assert loaded["objstore_url"] == "tgpstore://bucket/prefix"
    finally:
        from trailgrep import objstore
        from trailgrep.engine import unregister_provider
        unregister_provider("tgpsearch")
        objstore._SCHEMES.pop("tgpstore", None)


def test_the_app_loads_its_plugins_says_so_and_lists_them_at_start(folder, tmp_path):
    from trailgrep.engine.fake import FakeEngine
    from trailgrep.server.app import App
    from trailgrep.server.main import startup_lines
    from trailgrep.sources import get_source

    name = _module(folder, "tgp_app_source", """
        from trailgrep.sources import SourceType, register

        register(SourceType(id="tgp:app", title="Tgp app", category="saas",
                            connection=("push",), normalize=lambda event: {}))
    """)
    lines = []
    app = App({"data_dir": str(tmp_path / "data"), "scheduler": False, "plugins": name},
              engine=FakeEngine(), log=lines.append)
    try:
        assert app.plugins == [name]
        assert any("plugin loaded: %s" % name in line for line in lines)
        assert get_source("tgp:app").title == "Tgp app"
        assert "  Plugins  %s" % name in startup_lines(app)
    finally:
        app.close()
        # The source type of the plugin must not stay registered for the tests that
        # run after this one and list every source type.
        from trailgrep import sources
        sources._REGISTRY.pop("tgp:app", None)
    plain = App({"data_dir": str(tmp_path / "plain"), "scheduler": False}, engine=FakeEngine())
    try:
        assert plain.plugins == []
        assert not any(line.startswith("  Plugins") for line in startup_lines(plain))
    finally:
        plain.close()


def test_the_command_line_loads_the_plugins_of_the_environment(folder):
    from trailgrep.cli.main import main

    name = _module(folder, "tgp_cli_mark", "import os\nos.environ['TGP_CLI_MARK'] = 'yes'\n")
    out, err = io.StringIO(), io.StringIO()
    try:
        assert main(["version"], {"TRAILGREP_PLUGINS": name}, out, err) == 0
        assert os.environ.get("TGP_CLI_MARK") == "yes" and out.getvalue().startswith("trailgrep ")
    finally:
        os.environ.pop("TGP_CLI_MARK", None)
    out, err = io.StringIO(), io.StringIO()
    assert main(["version"], {"TRAILGREP_PLUGINS": "tgp_cli_missing"}, out, err) == 2
    assert "the plugin tgp_cli_missing could not be imported" in err.getvalue()
    assert out.getvalue() == ""


def test_a_worker_process_loads_the_plugins_it_is_handed(folder, tmp_path):
    """`_start_worker` runs first in every ingest worker process, which starts as a new
    Python process and has none of the server's registrations."""
    name = _module(folder, "tgp_worker_step", """
        from trailgrep.ingest.transforms import register_step

        register_step("tgp_stamp", lambda spec, context: lambda event, metadata: event)
    """)
    script = textwrap.dedent("""
        import sys
        from trailgrep.connections import parallel
        from trailgrep.ingest.transforms import step_types
        assert "tgp_stamp" not in step_types()
        parallel._start_worker({"data_dir": sys.argv[1], "plugins": sys.argv[2]}, {}, {},
                               "r1", {"source_type": "json", "index": "main",
                                      "transforms": [{"type": "tgp_stamp"}]}, None)
        assert "tgp_stamp" in step_types()
        print("worker ok")
    """)
    done = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path / "data"), name],
        env=dict(os.environ, PYTHONPATH=os.pathsep.join([SRC, str(folder)])),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=120)
    assert done.returncode == 0 and "worker ok" in done.stdout, done.stderr[-2000:]


def test_the_setting_is_described_like_the_others():
    kind, default, description = config.SETTINGS["plugins"]
    assert kind == "plugins" and default is None and "package.module" in description
