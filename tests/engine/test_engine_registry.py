"""The search engine is chosen by configuration: `trailgrep.engine.open_engine` and the
provider registry behind it."""

import os
import subprocess
import sys

import pytest

from trailgrep import engine as engines
from trailgrep.engine import (
    DEFAULT_PROVIDER,
    PROVIDER_VARIABLE,
    ProviderError,
    address_kind,
    default_url,
    open_engine,
    provider_names,
    provider_title,
    register_provider,
    resolve_provider,
    unregister_provider,
)

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                   "src")
RECORDER_URL = "http://search.example.com:9200"


class Recorder(object):
    """A provider that only remembers how it was opened."""

    name = "recorder"

    def __init__(self, url, **options):
        self.url = url
        self.options = options


@pytest.fixture()
def recorder():
    register_provider("recorder", Recorder, RECORDER_URL, title="Recorder")
    yield Recorder
    unregister_provider("recorder")


@pytest.fixture()
def own_module(tmp_path, monkeypatch):
    """A provider in a module of its own, as somebody outside Trailgrep would write one."""
    (tmp_path / "acme_search_provider.py").write_text(
        "class AcmeEngine(object):\n"
        "    name = 'acme'\n"
        "    default_url = 'https://acme-search.example.com'\n"
        "    def __init__(self, url, **options):\n"
        "        self.url, self.options = url, options\n"
        "\n"
        "class NoAddress(object):\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "\n"
        "NOT_CALLABLE = 3\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    yield "acme_search_provider"
    sys.modules.pop("acme_search_provider", None)


# ---------------------------------------------------------------------- which provider


def test_with_nothing_set_the_engine_is_trailgrep_s_own_in_its_usual_folder(
        tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    made = open_engine(environ={})
    assert DEFAULT_PROVIDER == "chunk" and made.name == "chunk"
    assert type(made).__name__ == "ChunkEngine"
    assert made.root == str(tmp_path / "trailgrep-data" / "chunks")
    assert os.listdir(str(tmp_path)) == [], "opening an engine writes nothing"
    assert resolve_provider(None, {}) == "chunk"
    assert resolve_provider("", {PROVIDER_VARIABLE: "  "}) == "chunk"


def test_the_address_of_a_service_needs_its_engine_named():
    """With no engine named the engine is Trailgrep's own, which keeps a folder. The
    address of a service is then a mistake, and it is said with what to set: the
    service would otherwise never be asked."""
    with pytest.raises(ProviderError) as caught:
        open_engine(environ={"TRAILGREP_ENGINE_URL": "http://127.0.0.1:7280"})
    text = str(caught.value)
    assert "http://127.0.0.1:7280" in text and "no engine is named" in text
    assert "TRAILGREP_ENGINE=quickwit" in text
    with pytest.raises(ProviderError):
        open_engine(url="HTTPS://search.example.com", environ={})
    named = open_engine(environ={PROVIDER_VARIABLE: "quickwit",
                                 "TRAILGREP_ENGINE_URL": "http://127.0.0.1:7280"})
    assert type(named) is engines.QuickwitEngine
    usual = open_engine("quickwit", environ={})
    assert type(usual) is engines.QuickwitEngine
    assert usual.base.startswith("http://127.0.0.1:7280/")
    assert engines.is_service("http://127.0.0.1:7280") and engines.is_service(" https://x ")
    assert not engines.is_service("/var/lib/trailgrep/chunks")
    assert not engines.is_service("s3://bucket/prefix") and not engines.is_service(None)


def test_the_environment_names_the_provider_and_its_address(recorder):
    made = open_engine(environ={PROVIDER_VARIABLE: "recorder"})
    assert type(made) is Recorder and made.url == RECORDER_URL
    made = open_engine(environ={PROVIDER_VARIABLE: " Recorder ",
                                "TRAILGREP_ENGINE_URL": "http://10.0.0.7:9200"})
    assert type(made) is Recorder and made.url == "http://10.0.0.7:9200"


def test_an_explicit_provider_and_address_win_over_the_environment(recorder):
    environ = {PROVIDER_VARIABLE: "quickwit", "TRAILGREP_ENGINE_URL": "http://10.0.0.7:7280"}
    made = open_engine("recorder", "http://search.example.com:1234", environ=environ)
    assert type(made) is Recorder and made.url == "http://search.example.com:1234"
    # the provider is given, the address is not: the address still comes from the environment
    assert open_engine("recorder", environ=environ).url == "http://10.0.0.7:7280"
    assert type(open_engine(None, environ=environ)) is engines.QuickwitEngine


def test_the_process_environment_is_read_when_none_is_given(recorder, monkeypatch):
    monkeypatch.setenv(PROVIDER_VARIABLE, "recorder")
    monkeypatch.setenv("TRAILGREP_ENGINE_URL", "http://10.0.0.9:9200")
    made = open_engine()
    assert type(made) is Recorder and made.url == "http://10.0.0.9:9200"
    monkeypatch.delenv(PROVIDER_VARIABLE)
    monkeypatch.delenv("TRAILGREP_ENGINE_URL")
    assert open_engine().name == "chunk"


def test_options_are_passed_to_the_provider(recorder):
    made = open_engine("recorder", RECORDER_URL, timeout=7.5, verify=False)
    assert made.options == {"timeout": 7.5, "verify": False}
    assert open_engine("recorder", environ={}).options == {}
    assert open_engine("quickwit", environ={}, timeout=3).timeout == 3


# ---------------------------------------------------------------------- a provider of your own


def test_a_dotted_path_loads_a_provider_trailgrep_has_never_heard_of(own_module):
    path = own_module + ":AcmeEngine"
    made = open_engine(path, "https://search.example.com", shards=2)
    assert type(made).__name__ == "AcmeEngine" and made.name == "acme"
    assert made.url == "https://search.example.com" and made.options == {"shards": 2}
    assert open_engine(environ={PROVIDER_VARIABLE: path}).url == "https://acme-search.example.com"
    assert resolve_provider(path, {}) == path
    assert path not in provider_names(), "a dotted path is not registered by being used"


def test_a_dotted_path_without_a_default_address_needs_one(own_module):
    path = own_module + ":NoAddress"
    assert open_engine(path, "https://search.example.com").url == "https://search.example.com"
    with pytest.raises(ValueError) as caught:
        open_engine(path, environ={})
    assert "has no default address" in str(caught.value)
    assert "TRAILGREP_ENGINE_URL" in str(caught.value)


@pytest.mark.parametrize("path, said", [
    ("acme_search_provider:Missing", "has no Missing"),
    ("acme_search_provider:NOT_CALLABLE", "is not a class or a function"),
    ("acme_search_provider:", "package.module:Class"),
    (":AcmeEngine", "package.module:Class"),
])
def test_a_dotted_path_that_names_nothing_usable_says_so(own_module, path, said):
    with pytest.raises(ValueError) as caught:
        open_engine(path, "https://search.example.com")
    assert said in str(caught.value)


# ---------------------------------------------------------------------- what goes wrong


def test_an_unknown_name_is_refused_with_the_known_ones():
    with pytest.raises(ValueError) as caught:
        open_engine("elasticsearch", environ={})
    text = str(caught.value)
    assert "'elasticsearch'" in text
    for name in provider_names():
        assert name in text
    assert "package.module:Class" in text, "it says how to bring a provider of your own"
    assert isinstance(caught.value, ProviderError)
    with pytest.raises(ValueError):
        open_engine(environ={PROVIDER_VARIABLE: "elasticsearch"})
    with pytest.raises(ValueError):
        default_url("elasticsearch")


def test_a_provider_whose_module_cannot_be_imported_says_which_and_why():
    register_provider("halfinstalled", "trailgrep_no_such_package.provider:Engine",
                      "http://127.0.0.1:1")
    try:
        with pytest.raises(ValueError) as caught:
            open_engine("halfinstalled", environ={})
    finally:
        unregister_provider("halfinstalled")
    text = str(caught.value)
    assert "provider halfinstalled cannot be used" in text
    assert "trailgrep_no_such_package.provider could not be imported" in text
    assert "No module named 'trailgrep_no_such_package'" in text, "the cause is kept"
    assert PROVIDER_VARIABLE in text and "quickwit" in text, "and what to do about it"
    assert isinstance(caught.value.__cause__, ImportError)


def test_a_provider_module_is_loaded_only_when_that_provider_is_opened():
    """Registering a name imports nothing: the module is touched by `open_engine` and by
    nothing before it. A deployment on Quickwit never loads the code of the chunk engine.
    The chunk engine does load `fake`, which holds the query semantics it checks its rows
    with, and `quickwit` comes with the package for the names it has always offered."""
    code = ("import sys\n"
            "import trailgrep.engine as engines\n"
            "engines.register_provider('later', 'trailgrep_no_such_package:Engine', None)\n"
            "engines.open_engine('quickwit', environ={})\n"
            "print(sorted(name for name in sys.modules\n"
            "             if name.startswith('trailgrep.engine.')))\n"
            "engines.open_engine(environ={})\n"
            "print(sorted(name for name in sys.modules\n"
            "             if name.startswith('trailgrep.engine.')))\n")
    env = dict(os.environ, PYTHONPATH=SRC)
    env.pop(PROVIDER_VARIABLE, None)
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    on_quickwit, on_chunk = done.stdout.splitlines()
    assert "trailgrep.engine.chunk" not in on_quickwit
    assert "trailgrep.engine.chunk.engine" in on_chunk


# ---------------------------------------------------------------------- the registry itself


def test_the_built_in_providers_and_their_addresses():
    assert provider_names() == ["chunk", "quickwit"], \
        "Trailgrep's own engine first, then Quickwit"
    assert provider_names() == list(engines.BUILT_IN)
    assert default_url("quickwit") == "http://127.0.0.1:7280"
    assert default_url("QuickWit") == "http://127.0.0.1:7280"
    assert default_url("chunk") == "trailgrep-data/chunks"
    assert provider_title("quickwit") == "Quickwit"
    assert provider_title("chunk") == "the chunk engine"
    assert [address_kind(name) for name in provider_names()] == ["folder", "url"]
    assert provider_title("acme.search:Engine") == "acme.search:Engine"
    assert provider_title(None) == "the search engine"


def test_registering_takes_a_class_a_callable_or_a_dotted_path(own_module):
    made = []

    def build(url, **options):
        made.append((url, options))
        return Recorder(url, **options)

    try:
        register_provider("by-class", Recorder, RECORDER_URL)
        register_provider("by_callable", build, "http://127.0.0.1:9201", title="By Callable")
        register_provider("by-path", own_module + ":AcmeEngine", "http://127.0.0.1:9202")
        assert provider_names() == ["chunk", "quickwit", "by-class", "by-path",
                                    "by_callable"]
        assert type(open_engine("by-class", environ={})) is Recorder
        assert open_engine("by_callable", environ={}, depth=1).url == "http://127.0.0.1:9201"
        assert made == [("http://127.0.0.1:9201", {"depth": 1})]
        assert type(open_engine("by-path", environ={})).__name__ == "AcmeEngine"
        assert open_engine("by-path", environ={}).url == "http://127.0.0.1:9202"
        assert provider_title("by_callable") == "By Callable"
        assert provider_title("by-class") == "by-class"
        register_provider("by-class", build, "http://127.0.0.1:9203")     # replaces
        assert open_engine("by-class", environ={}).url == "http://127.0.0.1:9203"
    finally:
        for name in ("by-class", "by_callable", "by-path"):
            unregister_provider(name)
    assert provider_names() == ["chunk", "quickwit"]


@pytest.mark.parametrize("name, target", [
    ("Has Spaces", Recorder), ("", Recorder), ("a:b", Recorder), ("fine", 3),
    ("fine", "no-colon-here"),
])
def test_registering_refuses_what_could_never_be_opened(name, target):
    with pytest.raises(ValueError):
        register_provider(name, target, RECORDER_URL)
    assert provider_names() == ["chunk", "quickwit"]


# ---------------------------------------------------------------------- the settings


def test_the_server_setting_selects_the_provider_and_its_default_address(recorder):
    from trailgrep.server.config import ConfigError, load_config
    usual = load_config({})
    assert usual["engine"] == "chunk" and usual.sources["engine"] == "default"
    assert usual["engine_url"] == os.path.join(usual["data_dir"], "chunks")
    named = load_config({"TRAILGREP_ENGINE": "quickwit"})
    assert (named["engine"], named["engine_url"]) == ("quickwit", "http://127.0.0.1:7280")
    assert named.sources["engine"] == "TRAILGREP_ENGINE"
    assert named.sources["engine_url"] == "default"
    own = load_config({"TRAILGREP_ENGINE": "Recorder"})
    assert (own["engine"], own["engine_url"]) == ("recorder", RECORDER_URL)
    placed = load_config({"TRAILGREP_ENGINE": "quickwit",
                          "TRAILGREP_ENGINE_URL": "https://search.example.com:7280/"})
    assert placed["engine_url"] == "https://search.example.com:7280"
    flag = load_config({"TRAILGREP_ENGINE": "chunk"}, None, {"engine": "quickwit"})
    assert (flag["engine"], flag["engine_url"]) == ("quickwit", "http://127.0.0.1:7280")
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_ENGINE": "elasticsearch"})
    assert "engine (TRAILGREP_ENGINE) is not usable ('elasticsearch')" in str(caught.value)
    assert "chunk, quickwit" in str(caught.value)
    # OpenSearch was a built-in engine once. It is not one now, and a deployment still
    # set to it is told so in the same way as for any name nobody knows.
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_ENGINE": "opensearch"})
    assert "engine (TRAILGREP_ENGINE) is not usable ('opensearch')" in str(caught.value)
    with pytest.raises(ProviderError):
        resolve_provider("opensearch", {})


def test_a_provider_of_your_own_is_accepted_as_a_setting(own_module):
    from trailgrep.server.config import ConfigError, load_config
    path = own_module + ":AcmeEngine"
    found = load_config({"TRAILGREP_ENGINE": path})
    assert (found["engine"], found["engine_url"]) == (path, "https://acme-search.example.com")
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_ENGINE": own_module + ":NoAddress"})
    assert "has no default address" in str(caught.value)
    given = load_config({"TRAILGREP_ENGINE": own_module + ":NoAddress",
                         "TRAILGREP_ENGINE_URL": "https://search.example.com"})
    assert given["engine_url"] == "https://search.example.com"


def test_the_defaults_written_outside_the_engine_package_are_the_registry_s():
    """The settings table and the command line repeat the default provider and its
    address, so that they can be shown without loading the engine package. They must
    say what the registry says."""
    from trailgrep.cli import context
    from trailgrep.server.config import SETTINGS
    assert SETTINGS["engine"][1] == DEFAULT_PROVIDER == context.DEFAULT_ENGINE
    assert SETTINGS["engine_url"][1] == default_url(DEFAULT_PROVIDER) \
        == context.DEFAULT_ENGINE_URL


def test_the_server_opens_the_engine_its_settings_name(recorder, tmp_path):
    from trailgrep.server import App
    app = App({"data_dir": str(tmp_path / "data"), "engine": "recorder", "scheduler": False},
              env={"TRAILGREP_SECRET_KEY": "test-only-secret-key-0123456789abcdef"},
              service_modules=[], route_modules=[])
    try:
        assert type(app.engine) is Recorder and app.engine.url == RECORDER_URL
    finally:
        app.close()


# ---------------------------------------------------------------------- an engine in a folder


def test_an_engine_that_keeps_a_folder_takes_a_path_and_lives_in_the_data_folder(tmp_path):
    from trailgrep.server.config import ConfigError, load_config
    data = str(tmp_path / "data")
    usual = load_config({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_DATA_DIR": data})
    assert usual["engine_url"] == os.path.join(data, "chunks")
    placed = load_config({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_DATA_DIR": data,
                          "TRAILGREP_ENGINE_URL": str(tmp_path / "elsewhere") + "/"})
    assert placed["engine_url"] == str(tmp_path / "elsewhere")
    as_url = load_config({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_DATA_DIR": data,
                          "TRAILGREP_ENGINE_URL": "file://" + str(tmp_path / "third")})
    assert as_url["engine_url"] == str(tmp_path / "third")
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_DATA_DIR": data,
                     "TRAILGREP_ENGINE_URL": "http://127.0.0.1:7280"})
    assert "must be a folder or a bucket" in str(caught.value)
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_ENGINE": "quickwit", "TRAILGREP_ENGINE_URL": "/var/lib/x"})
    assert "must be an http:// or https:// URL" in str(caught.value)
    opened = open_engine(usual["engine"], usual["engine_url"])
    assert opened.name == "chunk" and opened.health() and opened.list_indexes() == []


def test_an_engine_that_keeps_a_folder_takes_a_bucket_address_as_it_is(tmp_path):
    from trailgrep.server.config import ConfigError, load_config
    data = str(tmp_path / "data")
    for address in ("s3://logs-bucket/trailgrep", "gs://logs-bucket/trailgrep/",
                    "az://container/trailgrep"):
        loaded = load_config({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_DATA_DIR": data,
                              "TRAILGREP_ENGINE_URL": address})
        assert loaded["engine_url"] == address.rstrip("/")
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_ENGINE": "chunk", "TRAILGREP_DATA_DIR": data,
                     "TRAILGREP_ENGINE_URL": "s3:///trailgrep"})
    assert "names no bucket" in str(caught.value)
    # An engine with a served address still refuses a bucket.
    with pytest.raises(ConfigError) as caught:
        load_config({"TRAILGREP_ENGINE": "quickwit",
                     "TRAILGREP_ENGINE_URL": "s3://logs-bucket/trailgrep"})
    assert "must be an http:// or https:// URL" in str(caught.value)
    # The engine itself says which addresses it takes when it is opened.
    with pytest.raises(engines.EngineError) as caught:
        open_engine("chunk", "ftp://host/folder")
    assert "s3://" in str(caught.value)


def test_a_provider_says_whether_its_address_is_a_url_or_a_folder(own_module):
    try:
        register_provider("in-a-folder", Recorder, "some/folder", address="folder")
        assert address_kind("in-a-folder") == "folder"
        with pytest.raises(ValueError):
            register_provider("odd", Recorder, RECORDER_URL, address="socket")
    finally:
        unregister_provider("in-a-folder")
    assert address_kind(own_module + ":AcmeEngine") == "url"
    with pytest.raises(ProviderError):
        address_kind("elasticsearch")
