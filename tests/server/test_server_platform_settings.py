"""The settings other packages read: declared once, accepted from the file, shown with
their source, and handed to the package that uses them."""

import pytest
from server_testlib import make_app

from trailgrep.server import config as config_module
from trailgrep.server.config import SETTINGS, ConfigError, load_config

DETECT = ("detect_lag_seconds", "detect_catch_up_seconds", "detect_catch_up_max_windows",
          "detect_catch_up_budget_seconds", "detect_backtest_workers")
CONNECTIONS = ("backfill_workers", "backfill_split_mb", "commit_timeout_secs", "streams_file",
               "threat_feeds", "service_role_arn", "log_access_template_url")
ROLE = "arn:aws:iam::111122223333:role/trailgrep-server"
TEMPLATE = "https://example-templates.s3.amazonaws.com/trailgrep-log-access.yaml"


class Svc(object):
    """What a connections helper reads: `svc.app.config` and whether it was started."""

    def __init__(self, config, threaded=True):
        self.app = type("Holder", (object,), {"config": config})()
        self.threaded = threaded


def test_every_setting_of_the_two_packages_is_declared():
    for name in DETECT + CONNECTIONS:
        assert name in SETTINGS, name
        kind, _, description = SETTINGS[name]
        assert kind and description and not description.endswith(".")


def test_declared_defaults_are_the_ones_the_detect_package_uses():
    from trailgrep.detect import evaluator, hunt, service
    assert SETTINGS["detect_lag_seconds"][1] == service.DEFAULT_LAG_SECONDS
    assert SETTINGS["detect_catch_up_seconds"][1] == service.DEFAULT_CATCH_UP_SECONDS
    assert SETTINGS["detect_catch_up_max_windows"][1] == evaluator.DEFAULT_CATCH_UP_WINDOWS
    assert SETTINGS["detect_catch_up_budget_seconds"][1] == \
        service.DEFAULT_CATCH_UP_BUDGET_SECONDS
    assert SETTINGS["detect_backtest_workers"][1] == hunt.DEFAULT_WORKERS
    assert config_module._RANGES["detect_backtest_workers"] == (1, hunt.MAX_WORKERS)


def test_connections_settings_are_unset_by_default_so_the_package_decides(tmp_path):
    from trailgrep.connections import backfill, parallel, pieces
    config = load_config(env={}, overrides={"data_dir": str(tmp_path)})
    for name in CONNECTIONS:
        assert config[name] is None and config.sources[name] == "default", name
    assert config_module._RANGES["backfill_workers"] == (1, parallel.MAX_WORKERS)
    assert config_module._ROLE_ARN.pattern == __import__(
        "trailgrep.connections.awslink", fromlist=["x"])._ROLE_ARN.pattern
    svc = Svc(config)
    assert 1 <= parallel.worker_count(svc) <= parallel.DEFAULT_WORKERS
    assert parallel.worker_count(Svc(config, threaded=False)) == 1
    assert pieces.piece_bytes(svc) == pieces.PIECE_BYTES == 16 * 1024 * 1024
    assert backfill.commit_timeout(svc) == backfill.COMMIT_TIMEOUT_SECONDS == 10.0


def test_the_environment_sets_them_and_the_packages_read_them(tmp_path):
    from trailgrep.connections import backfill, parallel, pieces
    env = {"TRAILGREP_DATA_DIR": str(tmp_path), "TRAILGREP_BACKFILL_WORKERS": "8",
           "TRAILGREP_BACKFILL_SPLIT_MB": "0.5", "TRAILGREP_COMMIT_TIMEOUT_SECS": "15",
           "TRAILGREP_STREAMS_FILE": str(tmp_path / "streams.yaml"),
           "TRAILGREP_THREAT_FEEDS": " all ", "TRAILGREP_SERVICE_ROLE_ARN": ROLE,
           "TRAILGREP_LOG_ACCESS_TEMPLATE_URL": TEMPLATE,
           "TRAILGREP_DETECT_LAG_SECONDS": "120", "TRAILGREP_DETECT_CATCH_UP_SECONDS": "0",
           "TRAILGREP_DETECT_CATCH_UP_MAX_WINDOWS": "12",
           "TRAILGREP_DETECT_CATCH_UP_BUDGET_SECONDS": "2.5",
           "TRAILGREP_DETECT_BACKTEST_WORKERS": "2"}
    config = load_config(env=env)
    assert config["backfill_workers"] == 8 and config["backfill_split_mb"] == 0.5
    assert config["commit_timeout_secs"] == 15
    assert config["streams_file"] == str(tmp_path / "streams.yaml")
    assert config["threat_feeds"] == "all"
    assert config["service_role_arn"] == ROLE
    assert config["log_access_template_url"] == TEMPLATE
    assert (config["detect_lag_seconds"], config["detect_catch_up_seconds"]) == (120, 0)
    assert config["detect_catch_up_max_windows"] == 12
    assert config["detect_catch_up_budget_seconds"] == 2.5
    assert config["detect_backtest_workers"] == 2
    assert config.sources["backfill_workers"] == "TRAILGREP_BACKFILL_WORKERS"
    svc = Svc(config)
    assert parallel.worker_count(svc) == 8
    assert pieces.piece_bytes(svc) == 512 * 1024
    assert backfill.commit_timeout(svc) == 15.0
    assert pieces.piece_bytes(Svc(load_config(env={
        "TRAILGREP_DATA_DIR": str(tmp_path), "TRAILGREP_BACKFILL_SPLIT_MB": "0"}))) == 0


def test_the_config_file_accepts_them_and_the_environment_wins(tmp_path):
    path = tmp_path / "trailgrep.yaml"
    path.write_text(
        "data_dir: %s\n"
        "detect_lag_seconds: 90\n"
        "detect_catch_up_seconds: 3600\n"
        "detect_backtest_workers: 8\n"
        "backfill_workers: 6\n"
        "backfill_split_mb: 32\n"
        "commit_timeout_secs: 20\n"
        "streams_file: /etc/trailgrep/streams.yaml\n"
        "service_role_arn: %s\n"
        "log_access_template_url: %s\n"
        "threat_feeds:\n"
        "  - feodo_tracker\n"
        "  - name: internal-blocklist\n"
        "    url: https://feeds.example.com/blocklist.txt\n"
        "    format: plain\n" % (tmp_path, ROLE, TEMPLATE),
        encoding="utf-8")
    config = load_config(env={"TRAILGREP_CONFIG": str(path)})
    assert config["detect_lag_seconds"] == 90 and config["detect_catch_up_seconds"] == 3600
    assert config["detect_backtest_workers"] == 8 and config["backfill_workers"] == 6
    assert config["backfill_split_mb"] == 32 and config["commit_timeout_secs"] == 20
    assert config["streams_file"] == "/etc/trailgrep/streams.yaml"
    assert config["threat_feeds"] == ["feodo_tracker", {
        "name": "internal-blocklist", "url": "https://feeds.example.com/blocklist.txt",
        "format": "plain"}]
    # The code that fetches feeds accepts both entries: a built-in name and a definition.
    from trailgrep.connections.scheduled import Configured
    from trailgrep.enrich.threatintel import FEEDS
    feeds = Configured(Svc(config)).feeds()
    assert [feed.name for feed in feeds] == ["feodo_tracker", "internal-blocklist"]
    assert feeds[0] is FEEDS["feodo_tracker"] and feeds[1].format == "plain"
    assert config.sources["threat_feeds"] == "config file"
    both = load_config(env={"TRAILGREP_CONFIG": str(path), "TRAILGREP_BACKFILL_WORKERS": "2",
                            "TRAILGREP_THREAT_FEEDS": "feodo_tracker, tor_exit_nodes"})
    assert both["backfill_workers"] == 2
    assert both["threat_feeds"] == "feodo_tracker,tor_exit_nodes"
    assert both.sources["backfill_workers"] == "TRAILGREP_BACKFILL_WORKERS"


def test_threat_feeds_true_means_all_and_false_means_none(tmp_path):
    for text, expected in (("true", "all"), ("false", None), ("all", "all")):
        path = tmp_path / ("feeds-%s.yaml" % text)
        path.write_text("threat_feeds: %s\n" % text, encoding="utf-8")
        assert load_config(env={"TRAILGREP_CONFIG": str(path),
                                "TRAILGREP_DATA_DIR": str(tmp_path)})["threat_feeds"] == expected


def test_every_unusable_value_is_reported_together(tmp_path):
    env = {"TRAILGREP_DATA_DIR": str(tmp_path), "TRAILGREP_BACKFILL_WORKERS": "64",
           "TRAILGREP_DETECT_LAG_SECONDS": "-1", "TRAILGREP_COMMIT_TIMEOUT_SECS": "0",
           "TRAILGREP_SERVICE_ROLE_ARN": "trailgrep-server",
           "TRAILGREP_LOG_ACCESS_TEMPLATE_URL": "http://example.com/template.yaml",
           "TRAILGREP_DETECT_BACKTEST_WORKERS": "0", "TRAILGREP_THREAT_FEEDS": ",",
           "TRAILGREP_DETECT_CATCH_UP_BUDGET_SECONDS": "soon",
           "TRAILGREP_DETECT_CATCH_UP_MAX_WINDOWS": "0", "TRAILGREP_BACKFILL_SPLIT_MB": "nan"}
    with pytest.raises(ConfigError) as caught:
        load_config(env=env)
    assert caught.value.problems == [
        "detect_lag_seconds (TRAILGREP_DETECT_LAG_SECONDS) cannot be below 0",
        "detect_catch_up_max_windows (TRAILGREP_DETECT_CATCH_UP_MAX_WINDOWS) must be at least 1",
        "detect_catch_up_budget_seconds (TRAILGREP_DETECT_CATCH_UP_BUDGET_SECONDS) must be a "
        "number, not 'soon'",
        "detect_backtest_workers (TRAILGREP_DETECT_BACKTEST_WORKERS) must be between 1 and 16, "
        "not 0",
        "backfill_workers (TRAILGREP_BACKFILL_WORKERS) must be between 1 and 32, not 64",
        "backfill_split_mb (TRAILGREP_BACKFILL_SPLIT_MB) must be a number, not 'nan'",
        "commit_timeout_secs (TRAILGREP_COMMIT_TIMEOUT_SECS) must be above 0; leave it out for "
        "the default",
        "threat_feeds (TRAILGREP_THREAT_FEEDS) names no feed: ','",
        "service_role_arn (TRAILGREP_SERVICE_ROLE_ARN) must be an IAM role ARN such as "
        "arn:aws:iam::111122223333:role/trailgrep-server, not 'trailgrep-server'",
        "log_access_template_url (TRAILGREP_LOG_ACCESS_TEMPLATE_URL) must be the https:// URL "
        "of a file, not 'http://example.com/template.yaml'",
    ]


def test_a_file_value_of_the_wrong_shape_is_refused(tmp_path):
    path = tmp_path / "trailgrep.yaml"
    path.write_text("threat_feeds: 7\nbackfill_workers: 2.5\ndetect_lag_seconds: true\n",
                    encoding="utf-8")
    with pytest.raises(ConfigError) as caught:
        load_config(env={"TRAILGREP_CONFIG": str(path), "TRAILGREP_DATA_DIR": str(tmp_path)})
    text = str(caught.value)
    assert "threat_feeds (config file) must be all, feed names separated by commas" in text
    assert "backfill_workers (config file) must be a whole number, not 2.5" in text
    assert "detect_lag_seconds (config file) must be a number, not True" in text


def test_the_detect_service_runs_with_what_the_server_was_configured_with(tmp_path):
    from trailgrep.detect.service import DetectService
    app = make_app(tmp_path, config={
        "detect_lag_seconds": 120, "detect_catch_up_seconds": 0,
        "detect_catch_up_max_windows": 12, "detect_catch_up_budget_seconds": 2.5,
        "detect_backtest_workers": 2})
    service = DetectService(app)
    assert service.evaluator.lag == 120.0
    assert service.evaluator.catch_up_seconds == 0.0
    assert service.evaluator.catch_up_windows == 12
    assert service.evaluator.catch_up_budget == 2.5
    assert service.hunt_workers == 2


def test_the_detect_service_keeps_its_defaults_when_nothing_is_set(tmp_path):
    from trailgrep.detect import evaluator, hunt, service
    made = service.DetectService(make_app(tmp_path))
    assert made.evaluator.lag == float(service.DEFAULT_LAG_SECONDS)
    assert made.evaluator.catch_up_seconds == float(service.DEFAULT_CATCH_UP_SECONDS)
    assert made.evaluator.catch_up_windows == evaluator.DEFAULT_CATCH_UP_WINDOWS
    assert made.evaluator.catch_up_budget == float(service.DEFAULT_CATCH_UP_BUDGET_SECONDS)
    assert made.hunt_workers == hunt.DEFAULT_WORKERS


def test_the_link_step_takes_the_role_and_the_template_from_the_settings(tmp_path):
    from trailgrep.connections import workbench
    config = load_config(env={"TRAILGREP_DATA_DIR": str(tmp_path),
                              "TRAILGREP_SERVICE_ROLE_ARN": ROLE,
                              "TRAILGREP_LOG_ACCESS_TEMPLATE_URL": TEMPLATE})
    answer = workbench.link(Svc(config), {"bucket": "example-org-cloudtrail"})
    assert answer["missing"] == []
    assert answer["parameters"]["TrailgrepRoleArn"] == ROLE
    assert answer["cloudformation"]["template_url"] == TEMPLATE
    bare = workbench.link(Svc(load_config(env={"TRAILGREP_DATA_DIR": str(tmp_path)})),
                          {"bucket": "example-org-cloudtrail"})
    assert [item["setting"] for item in bare["missing"]] == [
        "TRAILGREP_SERVICE_ROLE_ARN", "TRAILGREP_LOG_ACCESS_TEMPLATE_URL"]


# -- setup from another machine ------------------------------------------------------------

def test_setup_from_anywhere_is_declared_off_and_reaches_the_first_run_rules(tmp_path):
    """`TRAILGREP_SETUP_FROM_ANYWHERE` lifts the rule that the first administrator is made
    on the machine itself. It is off unless someone turns it on, it can be set in the
    file as well as in the environment, and the first-run rules see either."""
    kind, default, description = SETTINGS["setup_from_anywhere"]
    assert kind == "bool" and default is False and "first" in description
    assert load_config(env={"TRAILGREP_DATA_DIR": str(tmp_path)})["setup_from_anywhere"] is False

    far = {"remote_ip": "203.0.113.77", "listen": "0.0.0.0:8280", "trust_proxy": False}
    closed = make_app(tmp_path / "closed", config={"listen": "0.0.0.0:8280"})
    try:
        status = closed.auth.firstrun.status(**far)
        assert status["local_only"] is True and status["allowed_from_this_address"] is False
    finally:
        closed.close()
    opened = make_app(tmp_path / "open", config={"listen": "0.0.0.0:8280",
                                                 "setup_from_anywhere": True})
    try:
        status = opened.auth.firstrun.status(**far)
        assert status["local_only"] is False and status["allowed_from_this_address"] is True
        assert opened.auth.firstrun.check(None, **far) == "anywhere"
    finally:
        opened.close()
    with pytest.raises(ConfigError) as refused:
        load_config(env={"TRAILGREP_DATA_DIR": str(tmp_path),
                         "TRAILGREP_SETUP_FROM_ANYWHERE": "perhaps"})
    assert "setup_from_anywhere" in str(refused.value)
