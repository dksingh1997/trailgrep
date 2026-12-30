"""Every seeded event, alert and case uses only identifiers reserved for examples, and
nothing in them is a value the real engine would refuse or drop.

Allowed: AWS's documentation account ids; addresses in the documentation ranges, the
private ranges and the IPv6 documentation prefix; names under `example.com` or the
reserved `.example` top-level domain; mail at those names. A short list of names is part
of the log formats themselves and says nothing about a real customer: AWS service names
(`ec2.amazonaws.com`, a bucket's own endpoint, the console sign-in URL), Kubernetes API
groups (`rbac.authorization.k8s.io`) and the names AWS gives cluster nodes
(`ip-10-0-1-11.ec2.internal`, built from a private address).
"""

import ipaddress
import re

from trailgrep.demo import workspace
from trailgrep.demo import world as w

ACCOUNTS = {"123456789012", "111122223333"}
NETWORKS = [ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "2001:db8::/32")]
FORMAT_NAMES = (".amazonaws.com", ".k8s.io", ".ec2.internal")
FORMAT_HOSTS = {"console.aws.amazon.com", "signin.aws.amazon.com"}
# Last labels that make a dotted name a host name. File names (`report.xlsx`), macOS
# bundles (`Slack.app`), event names (`git.push`), field paths (`actor.id`), rule ids
# (`cross.cloud.console-sign-in`) and people (`maya.patel`) end otherwise, which is why
# labels that are also everyday field names (`id`, `in`, `name`, `cloud`) are left out.
TLDS = set("""com net org edu gov mil io co us uk eu de fr nl se ch es pl ru cn jp kr au
    ca br za ai dev xyz online site tech biz internal local lan corp test invalid
    localhost example""".split())

UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
ACCOUNT = re.compile(r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])")
# A dotted quad after `/` is a version in a user agent (`Chrome/131.0.0.0`), not an address.
IPV4 = re.compile(r"(?<![\w./-])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-f]{1,4}:){2,7}:?[0-9a-f]{0,4}(?![\w:])", re.I)
MAIL = re.compile(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})")
HOST = re.compile(r"(?<![\w@.-])((?:[a-z0-9-]+\.)+[a-z]{2,})(?![\w-])")
STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?")
ZONE = re.compile(r"(Z|[+-]\d\d:?\d\d)$")


def _reserved_name(name):
    return name == w.DOMAIN or name.endswith("." + w.DOMAIN) or name.endswith(".example")


def _strings(value, path=""):
    """Every text in a document, keys included, with the path of the field it is in."""
    if isinstance(value, dict):
        for key, inner in value.items():
            here = "%s.%s" % (path, key) if path else str(key)
            yield here, str(key)
            for found in _strings(inner, here):
                yield found
    elif isinstance(value, (list, tuple)):
        for inner in value:
            for found in _strings(inner, path):
                yield found
    elif isinstance(value, str):
        yield path, value


def _faults(text):
    """What in `text` is outside the reserved identifiers: `[(kind, value)]`."""
    out = []
    for found in IPV4.findall(text):
        try:
            address = ipaddress.ip_address(found)
        except ValueError:
            continue                    # 999.1.2.3 is not an address
        if not any(address in net for net in NETWORKS if net.version == 4):
            out.append(("address", found))
    for found in IPV6.findall(text):
        try:
            address = ipaddress.ip_address(found)
        except ValueError:
            continue                    # a time such as 10:42:07 or a MAC address
        if not any(address in net for net in NETWORKS if net.version == 6):
            out.append(("address", found))
    for found in ACCOUNT.findall(UUID.sub("", text)):
        if found not in ACCOUNTS:
            out.append(("account", found))
    for found in MAIL.findall(text):
        if not _reserved_name(found.lower()):
            out.append(("mail", found))
    for found in HOST.findall(text.lower()):
        if found.rsplit(".", 1)[-1] not in TLDS or _reserved_name(found):
            continue
        if found in FORMAT_HOSTS or found.endswith(FORMAT_NAMES):
            continue
        out.append(("name", found))
    return out


def _documents(app):
    for name, _, _, _ in workspace.INDEXES:
        for event in app.engine.events(name):
            yield name, event
    for kind in ("alerts", "cases", "saved_queries", "connections"):
        for record in app.store.list_all(kind):
            yield kind, record.body


def test_the_scan_itself_finds_what_it_should():
    assert _faults("from 8.8.8.8 to 10.1.2.3 and 198.51.100.7") == [("address", "8.8.8.8")]
    assert _faults("Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36") == []
    assert _faults("answer 2001:db8:10::7 at 10:42:07") == []
    assert _faults("answer 2606:4700::1111") == [("address", "2606:4700::1111")]
    assert _faults("arn:aws:iam::777788889999:role/x") == [("account", "777788889999")]
    assert _faults("arn:aws:iam::123456789012:role/x 0b6f7e1c-1b2a-4c3d-8e9f-123456789013") == []
    assert _faults("ann@example.org, bob@mail.example.com") == [("mail", "example.org")]
    assert _faults("https://github.com/x and tenant.okta.com") == [("name", "github.com"),
                                                                 ("name", "tenant.okta.com")]
    assert _faults("ec2.amazonaws.com rbac.authorization.k8s.io git.push Slack.app a.b.json "
                   "ip-10-0-1-11.ec2.internal c2.t-cdn.example maya.patel") == []


def test_seeded_events_alerts_and_cases_use_only_reserved_identifiers(served):
    scanned = 0
    found = {}
    for origin, document in _documents(served["app"]):
        scanned += 1
        for path, text in _strings(document):
            if origin == "alerts" and path.startswith("provenance.events."):
                continue        # the rule's own filter, as the rule pack has it: no data
            for fault in _faults(text):
                found.setdefault(fault, "%s %s: %s" % (origin, path, text[:120]))
    assert scanned > 3000
    assert not found, sorted(found.items())[:20]


def test_both_documentation_accounts_and_all_three_documentation_ranges_are_used(served):
    text = " ".join(value for name in ("demo-cloud", "demo-identity", "demo-network")
                    for event in served["app"].engine.events(name)
                    for _, value in _strings(event))
    assert w.ACCOUNT_PROD in text and w.ACCOUNT_STAGING in text
    assert {w.ACCOUNT_PROD, w.ACCOUNT_STAGING} == ACCOUNTS == set(w.ACCOUNTS)
    for prefix in ("192.0.2.", "198.51.100.", "203.0.113."):
        assert prefix in text, prefix


def test_no_value_is_too_long_to_be_searched_on_the_real_engine(served):
    # The real engine keeps no value column and no tokens for a text of 255 bytes or more.
    longest = ("", 0)
    for name, _, _, _ in workspace.INDEXES:
        for event in served["app"].engine.events(name):
            for path, text in _strings(event):
                if len(text.encode("utf-8")) > longest[1]:
                    longest = (path, len(text.encode("utf-8")))
    assert 0 < longest[1] < 255, longest


def test_every_time_names_its_zone(served):
    app = served["app"]
    checked = 0
    names = [name for name, _, _, _ in workspace.INDEXES]
    names += [name for name in app.engine.list_indexes() if name.startswith("_")]
    for name in names:
        for event in app.engine.events(name):
            assert ZONE.search(event["_time"]), (name, event["_time"])
            for path, text in _strings(event):
                if STAMP.match(text):
                    checked += 1
                    assert ZONE.search(text), (name, path, text)
    assert checked > 6000
    for kind in ("alerts", "detections", "cases"):
        for record in app.store.list_all(kind):
            for path, text in _strings(record.body):
                if STAMP.match(text):
                    assert ZONE.search(text), (kind, path, text)
