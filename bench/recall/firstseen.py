"""Recall of the first-seen rules (`type: new_value`) on labelled histories.

    PYTHONPATH=src /usr/bin/python3 -m bench.recall.firstseen

A first-seen rule cannot be judged on one event: what it raises depends on what was seen
before. Each case here is therefore a history and what follows it: two or three weeks in
which an identity does what it always does, and then the thing the rule is for (a
sign-in from another country, a key used from another address, a role never assumed) or
something that must stay quiet (the usual value again, a newcomer with no history, a
value that returns inside the baseline).

The records are made here, in the form each source sends them, so nothing is downloaded.
Addresses are from the documentation ranges, the AWS account is 111122223333 and people
are at `example.com`. They go through the ingest pipeline as their source type
(`bench.recall.replay.read_events`) and then through `trailgrep.detect.Evaluator` with the
first-seen rules of the pack active, on event time, as the other recall checks do. The
evaluator fills what a rule has seen from the events before its first evaluation and
then judges every window, so a case exercises the same code as the running server.

CloudTrail has no country. The one AWS rule on a country needs the GeoIP step, which is
not part of ingest here: `GEO` stands in for it and writes the country of the few
addresses the cases use.

A case is **detected** when every rule it names raised at least one alert, and **clean**
when no first-seen rule raised anything.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import zlib
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from bench.recall.replay import ROOT, clean, load_pack_rules, markdown_table, read_events, replay

__all__ = ["CASES", "PACKS", "measure", "render", "main", "records_of"]

PACKS = ("aws", "okta", "github", "kubernetes")
DEFAULT_JSON = os.path.join(ROOT, "bench", "results", "recall-first-seen.json")
DEFAULT_MARKDOWN = os.path.join(ROOT, "bench", "results", "recall-first-seen.md")
NOW = 1797760800.0                       # 2026-12-20T10:00:00Z: when the new thing happens
DAY = 86400.0
ACCOUNT = "111122223333"
HOME, AWAY = "198.51.100.24", "203.0.113.80"
#: What the GeoIP step would write for the addresses of the cases.
GEO = {HOME: "IE", "198.51.100.30": "IE", AWAY: "BR"}


def _iso(moment: float) -> str:
    return datetime.fromtimestamp(moment, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _days(first: int = 20, last: int = 1) -> List[float]:
    """One moment a day, `first` to `last` days before the case's own moment."""
    return [NOW - day * DAY + 3600.0 for day in range(first, last - 1, -1)]


# ------------------------------------------------------------------------------ CloudTrail


def _user(name: str, key: Optional[str] = "AKIA3P5TXUAUREXAMPLE") -> Dict[str, Any]:
    found = {"type": "IAMUser", "principalId": "AIDA3P5TXUAURHEXAMPLE",
             "arn": "arn:aws:iam::%s:user/%s" % (ACCOUNT, name), "accountId": ACCOUNT,
             "userName": name}
    if key:
        found["accessKeyId"] = key
    return found


def _session(role: str, name: str) -> Dict[str, Any]:
    return {"type": "AssumedRole", "principalId": "AROAM4WK6J7VGYEXAMPLE:%s" % name,
            "arn": "arn:aws:sts::%s:assumed-role/%s/%s" % (ACCOUNT, role, name),
            "accountId": ACCOUNT, "accessKeyId": "ASIAQKZ2FO3R2EXAMPLE",
            "sessionContext": {"sessionIssuer": {
                "type": "Role", "principalId": "AROAM4WK6J7VGYEXAMPLE",
                "arn": "arn:aws:iam::%s:role/%s" % (ACCOUNT, role), "accountId": ACCOUNT,
                "userName": role}}}


def _role(name: str) -> str:
    return "arn:aws:iam::%s:role/%s" % (ACCOUNT, name)


def _trail(moment: float, name: str, identity: Dict[str, Any], source: str = "iam.amazonaws.com",
           address: str = HOME, **more: Any) -> Dict[str, Any]:
    record = {"eventVersion": "1.09", "eventTime": _iso(moment), "eventSource": source,
              "eventName": name, "awsRegion": "us-east-1", "sourceIPAddress": address,
              "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15.0 exe/x86_64",
              "userIdentity": identity, "eventType": "AwsApiCall", "managementEvent": True,
              "recipientAccountId": ACCOUNT, "eventCategory": "Management",
              "eventID": "%08x-0000-4000-8000-%012x" % (int(moment) % 2 ** 32,
                                                        zlib.crc32(name.encode("utf-8")))}
    record.update(more)
    return record


def _console(moment: float, identity: Dict[str, Any], address: str = HOME) -> Dict[str, Any]:
    identity = dict(identity)
    identity.pop("accessKeyId", None)
    return _trail(moment, "ConsoleLogin", identity, "signin.amazonaws.com", address,
                  responseElements={"ConsoleLogin": "Success"},
                  additionalEventData={"MFAUsed": "Yes"}, eventType="AwsConsoleSignIn")


def _assume(moment: float, identity: Dict[str, Any], role: str, address: str = HOME
            ) -> Dict[str, Any]:
    return _trail(moment, "AssumeRole", identity, "sts.amazonaws.com", address,
                  requestParameters={"roleArn": _role(role), "roleSessionName": "session"})


ALICE, BOB = _user("alice"), _user("bob", "AKIAQKZ2FO3R2EXAMPLE")
DEPLOY = _session("Deployer", "pipeline")


def _console_history() -> List[Dict[str, Any]]:
    return [_console(moment, ALICE) for moment in _days()]


def _api_history(name: str = "ListBuckets", source: str = "s3.amazonaws.com"
                 ) -> List[Dict[str, Any]]:
    return [_trail(moment, name, ALICE, source) for moment in _days()]


def _aws_new_country() -> List[Dict[str, Any]]:
    return _console_history() + [_console(NOW, ALICE, AWAY)]


def _aws_new_identity() -> List[Dict[str, Any]]:
    return _console_history() + [_console(NOW, BOB)]


def _aws_key_new_address() -> List[Dict[str, Any]]:
    return _api_history() + [_trail(NOW, "GetCallerIdentity", ALICE, "sts.amazonaws.com", AWAY)]


def _aws_user_new_role() -> List[Dict[str, Any]]:
    return [_assume(moment, ALICE, "ReadOnly") for moment in _days()] \
        + [_assume(NOW, ALICE, "OrganizationAdmin")]


def _aws_role_new_role() -> List[Dict[str, Any]]:
    return [_assume(moment, DEPLOY, "StagingDeploy") for moment in _days()] \
        + [_assume(NOW, DEPLOY, "OrganizationAdmin")]


def _aws_user_sensitive() -> List[Dict[str, Any]]:
    return [_trail(moment, "AttachRolePolicy", ALICE) for moment in _days()] \
        + [_trail(NOW, "CreateAccessKey", ALICE)]


def _aws_role_sensitive() -> List[Dict[str, Any]]:
    return [_trail(moment, "AttachRolePolicy", DEPLOY) for moment in _days()] \
        + [_trail(NOW, "StopLogging", DEPLOY, "cloudtrail.amazonaws.com")]


def _aws_usual() -> List[Dict[str, Any]]:
    """Everything again that the identities do every day."""
    out = _console_history() + _api_history()
    out += [_assume(moment, ALICE, "ReadOnly") for moment in _days()]
    out += [_trail(moment, "AttachRolePolicy", DEPLOY) for moment in _days()]
    out += [_console(NOW, ALICE, "198.51.100.30"), _trail(NOW + 60, "ListBuckets", ALICE,
                                                          "s3.amazonaws.com"),
            _assume(NOW + 120, ALICE, "ReadOnly"), _trail(NOW + 180, "AttachRolePolicy", DEPLOY)]
    return out


def _aws_newcomer() -> List[Dict[str, Any]]:
    """A user made three days ago: a new address, a first role and a first sensitive call
    are all there is to learn, not something new."""
    out = [_trail(NOW - 3 * DAY, "ListBuckets", BOB, "s3.amazonaws.com"),
           _assume(NOW - 3 * DAY + 60, BOB, "ReadOnly")]
    out += [_trail(NOW, "ListBuckets", BOB, "s3.amazonaws.com", AWAY),
            _assume(NOW + 60, BOB, "OrganizationAdmin"), _trail(NOW + 120, "CreateAccessKey", BOB)]
    return out


# ------------------------------------------------------------------------------ Okta


def _okta(moment: float, kind: str, user: str = "alice@example.com", country: str = "Ireland",
          address: str = HOME, system: str = "Mac OS X", browser: str = "CHROME",
          number: int = 64496) -> Dict[str, Any]:
    return {"uuid": "%08x-okta-%s" % (int(moment) % 2 ** 32, kind), "published": _iso(moment),
            "eventType": kind, "severity": "INFO",
            "actor": {"id": "00u1abcdEFGHijklm5d7", "type": "User", "alternateId": user,
                      "displayName": user.split("@")[0].title()},
            "client": {"userAgent": {"os": system, "browser": browser,
                                     "rawUserAgent": "Mozilla/5.0"},
                       "device": "Computer", "ipAddress": address,
                       "geographicalContext": {"country": country}},
            "outcome": {"result": "SUCCESS"},
            "securityContext": {"asNumber": number, "asOrg": "example broadband",
                                "isProxy": False}}


START, ADMIN = "user.session.start", "user.session.access_admin_app"


def _okta_history(kind: str) -> List[Dict[str, Any]]:
    return [_okta(moment, kind) for moment in _days()]


def _okta_signin_country() -> List[Dict[str, Any]]:
    return _okta_history(START) + [_okta(NOW, START, country="Brazil", address=AWAY)]


def _okta_admin_country() -> List[Dict[str, Any]]:
    return _okta_history(ADMIN) + [_okta(NOW, ADMIN, country="Brazil", address=AWAY)]


def _okta_admin_device() -> List[Dict[str, Any]]:
    return _okta_history(ADMIN) + [_okta(NOW, ADMIN, system="Windows 10", browser="FIREFOX")]


def _okta_admin_network() -> List[Dict[str, Any]]:
    return _okta_history(ADMIN) + [_okta(NOW, ADMIN, number=64511)]


def _okta_usual() -> List[Dict[str, Any]]:
    return _okta_history(START) + _okta_history(ADMIN) \
        + [_okta(NOW, START), _okta(NOW + 60, ADMIN)]


def _okta_returning() -> List[Dict[str, Any]]:
    """Three days in France in the user's first week, and France again today, three
    weeks later: seen before, and inside the baseline."""
    out = [_okta(moment, START) for moment in _days(25, 23)]
    out += [_okta(moment, START, country="France", address="198.51.100.30")
            for moment in _days(22, 20)]
    out += [_okta(moment, START) for moment in _days(19, 1)]
    return out + [_okta(NOW, START, country="France", address="198.51.100.30")]


def _okta_newcomer() -> List[Dict[str, Any]]:
    return [_okta(NOW - 2 * DAY, START, "bob@example.com"),
            _okta(NOW, START, "bob@example.com", "Brazil", AWAY),
            _okta(NOW + 60, ADMIN, "bob@example.com", "Brazil", AWAY)]


# ------------------------------------------------------------------------------ GitHub


def _github(moment: float, action: str, actor: str = "alice-example", country: str = "IE",
            address: str = HOME, **more: Any) -> Dict[str, Any]:
    record = {"@timestamp": int(moment * 1000), "_document_id": "doc-%d-%s" % (int(moment), action),
              "action": action, "actor": actor, "actor_ip": address,
              "actor_location": {"country_code": country}, "org": "example-org",
              "repo": "example-org/payments-api"}
    record.update(more)
    return record


OAUTH, PAT = "OAuth access token", "Fine-grained personal access token"


def _github_history() -> List[Dict[str, Any]]:
    return [_github(moment, "git.clone", programmatic_access_type=OAUTH) for moment in _days()]


def _github_country() -> List[Dict[str, Any]]:
    return _github_history() + [_github(NOW, "repo.download_zip", country="BR", address=AWAY)]


def _github_token() -> List[Dict[str, Any]]:
    return _github_history() + [_github(NOW, "git.clone", programmatic_access_type=PAT,
                                        hashed_token="ZXhhbXBsZS1oYXNoZWQtdG9rZW4tbm90LXJlYWw=")]


def _github_usual() -> List[Dict[str, Any]]:
    return _github_history() + [_github(NOW, "git.clone", programmatic_access_type=OAUTH),
                                _github(NOW + 60, "repo.access")]


# ------------------------------------------------------------------------------ Kubernetes

RUNNER = "system:serviceaccount:ci:build-runner"


def _kube(moment: float, verb: str, resource: str, user: str, namespace: str, name: str,
          subresource: Optional[str] = None, code: int = 200) -> Dict[str, Any]:
    ref = {"resource": resource, "namespace": namespace, "name": name, "apiVersion": "v1"}
    if subresource:
        ref["subresource"] = subresource
    return {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata",
            "auditID": "%08x-audit-%s" % (int(moment) % 2 ** 32, namespace),
            "stage": "ResponseComplete", "verb": verb,
            "user": {"username": user, "groups": ["system:authenticated"]},
            "sourceIPs": ["10.0.3.17"], "userAgent": "kubectl/v1.31.2 (linux/amd64)",
            "objectRef": ref, "responseStatus": {"metadata": {}, "code": code},
            "requestReceivedTimestamp": _iso(moment), "stageTimestamp": _iso(moment)}


def _secret_history() -> List[Dict[str, Any]]:
    return [_kube(moment, "get", "secrets", RUNNER, "ci", "registry-credentials")
            for moment in _days()]


def _exec_history() -> List[Dict[str, Any]]:
    return [_kube(moment, "create", "pods", "alice@example.com", "web", "web-5d8c7b6f4-abcde",
                  "exec", 101) for moment in _days()]


def _kube_secret() -> List[Dict[str, Any]]:
    return _secret_history() + [_kube(NOW, "list", "secrets", RUNNER, "payments", "")]


def _kube_exec() -> List[Dict[str, Any]]:
    return _exec_history() + [_kube(NOW, "create", "pods", "alice@example.com", "payments",
                                    "api-7c9d8b6f5-x2k4q", "exec", 101)]


def _kube_usual() -> List[Dict[str, Any]]:
    return _secret_history() + _exec_history() + [
        _kube(NOW, "get", "secrets", RUNNER, "ci", "registry-credentials"),
        _kube(NOW + 60, "create", "pods", "alice@example.com", "web", "web-5d8c7b6f4-abcde",
              "exec", 101)]


def _kube_refused() -> List[Dict[str, Any]]:
    """The service account asked for the secrets of another namespace and was refused:
    another rule's business (`k8s.secret.access-denied-burst`), not a first read."""
    return _secret_history() + [_kube(NOW, "list", "secrets", RUNNER, "payments", "", code=403)]


#: id, source type, what it is, the rules that must fire (none: it must stay quiet), records.
CASES: Sequence[Dict[str, Any]] = (
    {"id": "aws-console-new-country", "source": "aws:cloudtrail", "records": _aws_new_country,
     "title": "Console sign-in from Brazil after twenty days from Ireland",
     "expect": ["aws.signin.console-login-from-new-country"]},
    {"id": "aws-console-new-identity", "source": "aws:cloudtrail", "records": _aws_new_identity,
     "title": "First console sign-in of an identity",
     "expect": ["aws.signin.console-login-by-new-identity"]},
    {"id": "aws-key-new-address", "source": "aws:cloudtrail", "records": _aws_key_new_address,
     "title": "Long-term key used from another address",
     "expect": ["aws.iam.access-key-used-from-new-address"]},
    {"id": "aws-user-new-role", "source": "aws:cloudtrail", "records": _aws_user_new_role,
     "title": "IAM user assumes a role it never assumed",
     "expect": ["aws.sts.user-assumed-new-role"]},
    {"id": "aws-role-new-role", "source": "aws:cloudtrail", "records": _aws_role_new_role,
     "title": "Role session chains to a role never reached from that role",
     "expect": ["aws.sts.role-assumed-new-role"]},
    {"id": "aws-user-sensitive-call", "source": "aws:cloudtrail", "records": _aws_user_sensitive,
     "title": "IAM user makes its first CreateAccessKey call",
     "expect": ["aws.iam.sensitive-action-first-use-by-user"]},
    {"id": "aws-role-sensitive-call", "source": "aws:cloudtrail", "records": _aws_role_sensitive,
     "title": "Deployment role makes its first StopLogging call",
     "expect": ["aws.iam.sensitive-action-first-use-by-role"]},
    {"id": "okta-signin-new-country", "source": "okta:system", "records": _okta_signin_country,
     "title": "Okta sign-in from Brazil after twenty days from Ireland",
     "expect": ["okta.signin-from-new-country"]},
    {"id": "okta-admin-new-country", "source": "okta:system", "records": _okta_admin_country,
     "title": "Admin Console opened from Brazil",
     "expect": ["okta.admin-console-from-new-country"]},
    {"id": "okta-admin-new-device", "source": "okta:system", "records": _okta_admin_device,
     "title": "Admin Console opened with Windows and Firefox instead of macOS and Chrome",
     "expect": ["okta.admin-console-from-new-device"]},
    {"id": "okta-admin-new-network", "source": "okta:system", "records": _okta_admin_network,
     "title": "Admin Console opened from another autonomous system",
     "expect": ["okta.admin-console-from-new-network"]},
    {"id": "github-new-country", "source": "github:audit", "records": _github_country,
     "title": "GitHub account active from Brazil",
     "expect": ["github.activity-from-new-country"]},
    {"id": "github-new-token-kind", "source": "github:audit", "records": _github_token,
     "title": "GitHub account acts through a personal access token for the first time",
     "expect": ["github.programmatic-access-first-used"]},
    {"id": "k8s-secret-new-namespace", "source": "k8s:audit", "records": _kube_secret,
     "title": "CI service account lists the secrets of another namespace",
     "expect": ["k8s.secret.first-read-by-service-account"]},
    {"id": "k8s-exec-new-namespace", "source": "k8s:audit", "records": _kube_exec,
     "title": "Engineer opens a shell in another team's namespace",
     "expect": ["k8s.pod.exec-first-in-namespace"]},
    {"id": "aws-usual", "source": "aws:cloudtrail", "records": _aws_usual, "expect": [],
     "title": "AWS: what every identity does every day, once more"},
    {"id": "aws-newcomer", "source": "aws:cloudtrail", "records": _aws_newcomer, "expect": [],
     "title": "AWS: a user made three days ago does new things"},
    {"id": "okta-usual", "source": "okta:system", "records": _okta_usual, "expect": [],
     "title": "Okta: the usual country, device and network"},
    {"id": "okta-returning", "source": "okta:system", "records": _okta_returning, "expect": [],
     "title": "Okta: back in a country visited three weeks ago"},
    {"id": "okta-newcomer", "source": "okta:system", "records": _okta_newcomer, "expect": [],
     "title": "Okta: a user with two days of history signs in from abroad"},
    {"id": "github-usual", "source": "github:audit", "records": _github_usual, "expect": [],
     "title": "GitHub: the usual country and token, and activity on the website"},
    {"id": "k8s-usual", "source": "k8s:audit", "records": _kube_usual, "expect": [],
     "title": "Kubernetes: the usual namespaces"},
    {"id": "k8s-refused", "source": "k8s:audit", "records": _kube_refused, "expect": [],
     "title": "Kubernetes: a read of another namespace's secrets that was refused"},
)


def records_of(case: Dict[str, Any]) -> List[Dict[str, Any]]:
    maker: Callable[[], List[Dict[str, Any]]] = case["records"]
    return maker()


def _events(case: Dict[str, Any], folder: str) -> List[Dict[str, Any]]:
    path = os.path.join(folder, "%s.jsonl" % case["id"])
    with open(path, "w", encoding="utf-8") as handle:
        for item in records_of(case):
            handle.write(json.dumps(item) + "\n")
    events = list(read_events(path, case["source"]))
    for event in events:
        source = (event.get("ecs") or {}).get("source") if isinstance(event.get("ecs"), dict) \
            else None
        if isinstance(source, dict) and source.get("ip") in GEO and "geo" not in source:
            source["geo"] = {"country_iso_code": GEO[source["ip"]]}
    return events


def first_seen_rules(root: Optional[str] = None) -> List[Any]:
    """The first-seen rules of the packs, every one of them active."""
    out: List[Any] = []
    for pack in PACKS:
        rules, _ = load_pack_rules(os.path.join(root or os.path.join(ROOT, "rules"), pack))
        out.extend(rule for rule in rules if rule.is_new_value)
    return out


def measure(root: Optional[str] = None, cases: Optional[Sequence[Dict[str, Any]]] = None
            ) -> Dict[str, Any]:
    """Replay every case against the first-seen rules; the report as a document."""
    rules = first_seen_rules(root)
    out: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="trailgrep-recall-first-seen-") as folder:
        for case in (CASES if cases is None else cases):
            events = _events(case, folder)
            mine = [rule for rule in rules if case["source"] in rule.source_types]
            outcome = replay(mine, events)
            fired = {rule_id: counts["detections"]
                     for rule_id, counts in sorted(outcome.fired().items()) if counts["detections"]}
            expect = list(case["expect"])
            missed = [rule_id for rule_id in expect if rule_id not in fired]
            out.append({
                "id": case["id"], "title": case["title"], "source": case["source"],
                "events": outcome.events, "rules": len(mine), "expect": expect, "fired": fired,
                "missed": missed, "attack": bool(expect),
                "detected": bool(expect) and not missed,
                "only_expected": sorted(fired) == sorted(expect),
                "clean": not expect and not fired,
                "errors": outcome.errors,
            })
    attacks = [entry for entry in out if entry["attack"]]
    quiet = [entry for entry in out if not entry["attack"]]
    return {
        "packs": list(PACKS), "rule_count": len(rules),
        "rules": sorted(rule.id for rule in rules),
        "attack_cases": len(attacks), "detected": sum(1 for entry in attacks if entry["detected"]),
        "extra_alerts_on_attacks": sum(
            count for entry in attacks for rule_id, count in entry["fired"].items()
            if rule_id not in entry["expect"]),
        "quiet_cases": len(quiet), "clean": sum(1 for entry in quiet if entry["clean"]),
        "alerts_on_quiet": sum(sum(entry["fired"].values()) for entry in quiet),
        "cases": out,
    }


def render(report: Dict[str, Any]) -> str:
    lines = ["# First-seen rules on labelled histories", "",
             "%d of %d cases with something new detected; %d of %d quiet cases without an "
             "alert (%d alerts on quiet histories). %d first-seen rules ship in the packs %s." % (
                 report["detected"], report["attack_cases"], report["clean"],
                 report["quiet_cases"], report["alerts_on_quiet"], report["rule_count"],
                 ", ".join("`%s`" % name for name in report["packs"])), ""]
    rows = []
    for entry in report["cases"]:
        verdict = ("detected" if entry["detected"] else "MISSED") if entry["attack"] else (
            "clean" if entry["clean"] else "NOISE")
        rows.append([clean(entry["title"]), entry["events"], verdict,
                     ", ".join("`%s` %d" % (rule_id, count)
                               for rule_id, count in entry["fired"].items()) or "none",
                     ", ".join("`%s`" % rule_id for rule_id in entry["missed"]) or ""])
    lines.extend(markdown_table(["Case", "Events", "Result", "Alerts by rule", "Missed"], rows))
    return "\n".join(lines) + "\n"


def _write(path: str, text: str) -> None:
    folder = os.path.dirname(os.path.abspath(path))
    if folder and not os.path.isdir(folder):
        os.makedirs(folder)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m bench.recall.firstseen",
        description="Recall of the first-seen rules of the packs on labelled histories.")
    parser.add_argument("--rules", default=os.path.join(ROOT, "rules"),
                        help="the folder that holds the packs (default rules)")
    parser.add_argument("--json", default=DEFAULT_JSON, help="where to write the JSON report")
    parser.add_argument("--markdown", default=DEFAULT_MARKDOWN, help="where to write the table")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.rules):
        print("no rule folder at %s" % args.rules, file=sys.stderr)
        return 2
    report = measure(args.rules)
    text = render(report)
    print(text)
    _write(args.json, json.dumps(report, indent=2, sort_keys=False) + "\n")
    _write(args.markdown, text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
