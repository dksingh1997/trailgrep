"""Each attack story raises its expected alerts through the shipped rules."""

from trailgrep import demo
from trailgrep.api.testing import FakeApp
from trailgrep.demo import stories as told

NOW = 1797775200.0          # 2026-12-20T14:00:00Z
EXPECTED = {
    "okta-to-aws-takeover": {
        "okta.mfa-push-flood", "okta.mfa-push-denied-repeatedly",
        "okta.mfa-push-denied-then-approved", "okta.signin-new-device-and-new-country",
        "okta.impossible-travel", "aws.iam.access-key-created-for-another-user",
        "aws.cloudtrail.logging-stopped", "aws.s3.bulk-download",
        "correlation.identity.okta-push-fatigue-then-cloud-credential"},
    "github-token-theft": {
        "github.token-used-from-two-countries", "github.bulk-repository-clone",
        "correlation.github.token-in-two-countries-then-bulk-clone"},
    "kubernetes-node-breakout": {
        "k8s.pod.privileged-container-created", "k8s.pod.sensitive-hostpath-mount",
        "endpoint.osquery.shell-or-netcat-outbound-connection",
        "correlation.kubernetes.privilege-escalation-signals"},
    "dns-tunnel": {
        "network.dns.long-label-queries", "network.dns.unique-subdomain-volume",
        "network.dns.txt-or-null-query-volume",
        "endpoint.osquery.process-running-from-temporary-directory",
        "correlation.network.dns-command-and-control-indicators"},
    "finance-account-impossible-travel": {
        "google-workspace.suspicious-login", "google-workspace.mail-forwarding-out-of-domain",
        "google-workspace.drive-mass-download", "onepassword.signin-from-distant-locations",
        "onepassword.item-reveal-burst", "slack.anomaly-session-takeover-signals"},
}


def _check_stories(summary):
    assert [story["id"] for story in summary["stories"]] == list(EXPECTED)
    for story in summary["stories"]:
        fired = {alert["rule_id"] for alert in story["alerts"]}
        assert EXPECTED[story["id"]] <= set(story["rules"])
        missing = sorted(set(story["rules"]) - fired)
        assert not missing, "%s: these rules did not fire: %s" % (story["id"], missing)


def test_every_story_raises_its_alerts(seeded):
    _check_stories(seeded["summary"])


def test_stories_also_fire_over_a_week_and_at_an_odd_minute(tmp_path):
    # Seven days put the stories at their full distance from the end; a `now` that is not
    # on a round minute moves every evaluation window against the events.
    app = FakeApp(data_dir=str(tmp_path), now=lambda: NOW + 37 * 60 + 23)
    summary = demo.seed(app, days=7, events=3000, seed=11)
    _check_stories(summary)
    assert summary["alerts"]["by_severity"]["critical"] >= 4


def test_story_alerts_name_the_people_and_hosts_involved(seeded):
    app, summary = seeded["app"], seeded["summary"]
    wanted = {"okta-to-aws-takeover": "maya.patel@example.com",
              "github-token-theft": "dkim-example",
              "kubernetes-node-breakout": "system:serviceaccount:ci:deployer",
              "dns-tunnel": "10.20.3.27",
              "finance-account-impossible-travel": "olivia.brown@example.com"}
    for story in summary["stories"]:
        groups = [str(app.store.get("alerts", alert["id"]).body.get("group"))
                  for alert in story["alerts"]]
        assert any(wanted[story["id"]] in group for group in groups), (story["id"], groups)


def test_only_the_stories_raise_critical_alerts(seeded):
    app, summary = seeded["app"], seeded["summary"]
    in_stories = {alert["id"] for story in summary["stories"] for alert in story["alerts"]}
    critical = [record for record in app.store.list_all("alerts")
                if record.body["severity"] == "critical"]
    assert critical and all(record.id in in_stories for record in critical)


def test_every_step_has_a_query_that_shows_it(seeded):
    from trailgrep.detect.alerting import epoch
    app, summary = seeded["app"], seeded["summary"]
    start, end = epoch(summary["start"]), epoch(summary["end"])
    for story in summary["stories"]:
        assert len(story["steps"]) >= 2
        assert story["start"] <= story["steps"][0]["time"] <= story["end"]
        for step in story["steps"]:
            assert step["source"] in demo.SOURCES
            result = app.query(None, step["query"], start, end, limit=100)
            assert result.records(), (story["id"], step["title"], step["query"])


def test_cases_hold_the_alerts_of_their_stories(seeded):
    app, summary = seeded["app"], seeded["summary"]
    by_id = {story["id"]: story for story in summary["stories"]}
    for entry in summary["cases"]:
        linked = set(app.store.get("cases", entry["id"]).body["alerts"])
        wanted = {alert["id"] for name in entry["stories"] for alert in by_id[name]["alerts"]}
        assert linked == wanted and len(linked) >= 5


def test_stories_end_before_now_and_use_only_reserved_addresses():
    world, period, built = __import__("trailgrep.demo.logs", fromlist=["plan"]).plan(NOW, 7, 1)
    for story in built:
        assert period.start < story.start <= story.end < period.end - 3600
    for address in (told.INTRUDER_OKTA, told.INTRUDER_CODE, told.INTRUDER_MAIL):
        assert address.startswith("203.0.113.")
    assert told.TUNNEL_DOMAIN.endswith(".example")
