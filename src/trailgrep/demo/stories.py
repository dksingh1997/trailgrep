"""The attack stories hidden in the demo data.

Each story is a short sequence of events in two or more sources, written with the same
builders as the background activity, so the records look like everything around them.
`build(world, rng, period)` returns the stories; each one lists its steps (with a query
that shows the step) and the shipped rules that are expected to catch it.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Tuple

from . import flow, github, google, kube, okta, onepassword, osquery, slack, trail, zeek
from . import world as w
from .objects import Period, iso

WINDOWS_FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0"
INTRUDER_OKTA = "203.0.113.66"       # Amsterdam: the Okta and AWS story
INTRUDER_CODE = "203.0.113.141"      # Singapore: the GitHub and Kubernetes stories
INTRUDER_MAIL = "203.0.113.201"      # Sao Paulo: the finance account story
TUNNEL_DOMAIN = "cdn-telemetry.example"
#: How long before the finance story the demo must start for a first-seen rule to fire
#: in it: the week such a rule learns for, and an hour to spare.
FIRST_SEEN_HISTORY = 7 * 86400 + 3600
NEW_EVERYTHING = ("{New Geo-Location=POSITIVE, New Device=POSITIVE, New IP=POSITIVE, "
                  "New State=POSITIVE, New Country=POSITIVE, Velocity=POSITIVE, "
                  "New City=POSITIVE}")


class Story(object):
    """One attack: what happened, where to look and which rules should fire."""

    def __init__(self, id: str, title: str, summary: str, severity: str, start: float) -> None:
        self.id, self.title, self.summary, self.severity = id, title, summary, severity
        self.start = float(start)
        self.end = float(start)
        self.steps: List[Dict[str, Any]] = []
        self.rules: List[str] = []
        self.records: Dict[str, List[Tuple[float, Any]]] = {}

    def add(self, source: str, moment: float, record: Any) -> None:
        self.records.setdefault(source, []).append((moment, record))
        self.end = max(self.end, moment)

    def step(self, moment: float, source: str, title: str, query: str) -> None:
        self.steps.append({"time": iso(moment), "source": source, "title": title,
                           "query": query})

    def view(self) -> Dict[str, Any]:
        return {"id": self.id, "title": self.title, "summary": self.summary,
                "severity": self.severity, "start": iso(self.start), "end": iso(self.end),
                "rules": list(self.rules), "steps": [dict(step) for step in self.steps]}


def _takeover(world: w.World, rng: Any, period: Period) -> Story:
    """MFA fatigue on Okta, then AWS: console, a new access key, a stopped trail, backups."""
    start = period.story_time(250)
    victim = world.sre
    story = Story("okta-to-aws-takeover", "Push fatigue on Okta, then AWS data theft",
                  "%s was sent Okta push after push until one was approved. The intruder "
                  "signed in to the production AWS account from "
                  "Amsterdam, made an access key for a service user, stopped a trail and "
                  "downloaded the database backups." % victim.name, "critical", start)
    there = {"address": INTRUDER_OKTA, "geo": w.elsewhere_geo("amsterdam"),
             "agent": WINDOWS_FIREFOX, "network": "example hosting", "proxy": True}
    home = {"address": victim.home_ip}
    add = lambda moment, record: story.add(okta.SOURCE, moment, record)  # noqa: E731
    add(start - 2100, okta.session_start(world, rng, start - 2100, victim, **home))
    add(start - 2090, okta.push_sent(world, rng, start - 2090, victim, **home))
    add(start - 2080, okta.mfa(world, rng, start - 2080, victim, **home))
    clock = float(start)
    for attempt in range(9):
        add(clock, okta.push_sent(world, rng, clock, victim, **there))
        if attempt in (1, 3, 6, 8):
            add(clock + 9, okta.push_denied(world, rng, clock + 9, victim, **there))
            add(clock + 10, okta.mfa(world, rng, clock + 10, victim, "FAILURE", NEW_EVERYTHING,
                                     **there))
        clock += 58 + int(rng.random() * 14)
    add(clock, okta.push_sent(world, rng, clock, victim, **there))
    add(clock + 21, okta.mfa(world, rng, clock + 21, victim, "SUCCESS", NEW_EVERYTHING, **there))
    add(clock + 22, okta.session_start(world, rng, clock + 22, victim, "SUCCESS", NEW_EVERYTHING,
                                       **there))
    add(clock + 70, okta.sso(world, rng, clock + 70, victim, w.OKTA_APPS[0], **there))
    story.step(start, okta.SOURCE, "Ten Okta pushes in ten minutes, four denied, one approved",
               "_type=okta:system actor.alternateId=%s "
               "eventType=(system.push.send_factor_verify_push "
               "user.mfa.okta_verify.deny_push user.authentication.auth_via_mfa) "
               "| stats count() by eventType, outcome.result" % victim.email)
    story.step(clock + 22, okta.SOURCE, "Okta session from Amsterdam, 35 minutes after Boston",
               "_type=okta:system eventType=user.session.start actor.alternateId=%s "
               "| stats count() by client.ipAddress, client.geographicalContext.country"
               % victim.email)

    account, role = w.ACCOUNT_PROD, "AdministratorAccess"
    put = lambda moment, record: story.add(trail.SOURCE, moment,  # noqa: E731
                                           (account, w.REGION, record))
    clock += 130
    put(clock, trail.console_login(world, rng, clock, victim, account, role, INTRUDER_OKTA,
                                   WINDOWS_FIREFOX))
    story.step(clock, trail.SOURCE, "AWS console sign-in from the same address",
               "_type=aws:cloudtrail eventName=ConsoleLogin sourceIPAddress=%s" % INTRUDER_OKTA)
    for source, name, params in (
            ("sts.amazonaws.com", "GetCallerIdentity", None),
            ("iam.amazonaws.com", "ListUsers", None),
            ("iam.amazonaws.com", "ListAccessKeys", {"userName": "svc-backup"}),
            ("s3.amazonaws.com", "ListBuckets", {"Host": "s3.amazonaws.com"})):
        clock += 35 + int(rng.random() * 30)
        put(clock, trail.record(world, rng, clock, trail.sso_identity(world, victim, account, role,
                                                                      clock),
                                source, name, account, INTRUDER_OKTA, WINDOWS_FIREFOX,
                                params=params))
    clock += 95
    key_id = "AKIA" + w.token(w.UPPER, 9, world.seed, "stolen-key") + "EXAMPLE"
    put(clock, trail.record(
        world, rng, clock, trail.sso_identity(world, victim, account, role, clock),
        "iam.amazonaws.com", "CreateAccessKey", account, INTRUDER_OKTA, WINDOWS_FIREFOX,
        params={"userName": "svc-backup"},
        response={"accessKey": {"accessKeyId": key_id, "status": "Active",
                                "userName": "svc-backup",
                                "createDate": time.strftime("%b %d, %Y %I:%M:%S %p",
                                                            time.gmtime(clock))}},
        read_only=False))
    story.step(clock, trail.SOURCE, "Access key created for the service user svc-backup",
               "_type=aws:cloudtrail eventName=CreateAccessKey "
               "requestParameters.userName=svc-backup")
    clock += 170
    put(clock, trail.record(
        world, rng, clock, trail.sso_identity(world, victim, account, role, clock),
        "cloudtrail.amazonaws.com", "StopLogging", account, INTRUDER_OKTA, WINDOWS_FIREFOX,
        params={"name": "arn:aws:cloudtrail:%s:%s:trail/prod-data-events" % (w.REGION, account)},
        read_only=False))
    story.step(clock, trail.SOURCE, "The account's own trail stopped (the organization trail "
               "kept recording)", "_type=aws:cloudtrail eventName=StopLogging")
    clock += 240
    service_user = {"type": "IAMUser",
                    "principalId": "AIDA" + w.token(w.UPPER, 17, world.seed, "svc-backup"),
                    "arn": "arn:aws:iam::%s:user/svc-backup" % account, "accountId": account,
                    "accessKeyId": key_id, "userName": "svc-backup"}
    put(clock, trail.record(world, rng, clock, service_user, "s3.amazonaws.com", "ListBuckets",
                            account, INTRUDER_OKTA, trail.SDK,
                            params={"Host": "s3.amazonaws.com"}))
    first = clock + 40
    for part in range(48):
        clock += 9 + int(rng.random() * 7)
        put(clock, trail.object_read(
            world, rng, clock, service_user, account, INTRUDER_OKTA, trail.SDK, w.BACKUP_BUCKET,
            "postgres/payments/full-backup.sql.gz.part-%03d" % part,
            280000000 + int(rng.random() * 140000000)))
    story.step(first, trail.SOURCE, "48 backup parts, about 16 GB, read with the new key",
               "_type=aws:cloudtrail eventName=GetObject requestParameters.bucketName=%s "
               "| stats count() as objects, sum(additionalEventData.bytesTransferredOut) as bytes "
               "by userIdentity.arn, sourceIPAddress" % w.BACKUP_BUCKET)
    story.rules = ["okta.mfa-push-flood", "okta.mfa-push-denied-repeatedly",
                   "okta.mfa-push-denied-then-approved", "okta.signin-new-device-and-new-country",
                   "okta.impossible-travel", "okta.session-used-from-two-countries",
                   "okta.correlation.multiple-takeover-signals",
                   "correlation.identity.okta-impossible-travel-then-cloud-console",
                   "cross.cloud.long-lived-credential-created",
                   "aws.iam.access-key-created-for-another-user", "aws.cloudtrail.logging-stopped",
                   "aws.s3.bulk-download",
                   "correlation.identity.okta-push-fatigue-then-cloud-credential"]
    return story


def _token(world: w.World, rng: Any, period: Period) -> Story:
    """A developer's personal access token used from another country to clone everything."""
    start = period.story_time(149)
    victim = world.developer
    story = Story("github-token-theft", "Stolen GitHub token clones the organization",
                  "%s's personal access token, normally used from Boston, was used from "
                  "Singapore to clone 28 repositories in a quarter of an hour." % victim.name,
                  "critical", start)
    repositories = github.repos_of(world, victim)
    for offset in (-1500, -1380, 420):
        story.add(github.SOURCE, start + offset, github.git(
            world, rng, start + offset, "git.fetch", victim, w.pick(rng, repositories),
            victim.home_ip, "US", True))
    clock = float(start)
    for repository in world.repositories[:28]:
        story.add(github.SOURCE, clock, github.git(world, rng, clock, "git.clone", victim,
                                                   repository, INTRUDER_CODE, "SG", True,
                                                   "git/2.39.2"))
        clock += 18 + int(rng.random() * 24)
    story.step(start, github.SOURCE, "The same token from the United States and Singapore",
               "_type=github:audit actor=%s hashed_token:* "
               "| stats count() by actor_location.country_code, actor_ip" % victim.github)
    story.step(start + 60, github.SOURCE, "28 repositories cloned from one address",
               "_type=github:audit action=git.clone actor_ip=%s "
               "| stats dc(repository) as repositories by actor" % INTRUDER_CODE)
    story.rules = ["github.token-used-from-two-countries", "github.bulk-repository-clone",
                   "correlation.github.token-in-two-countries-then-bulk-clone"]
    return story


def _cluster(world: w.World, rng: Any, period: Period) -> Story:
    """The pipeline's service account starts a privileged pod and breaks out to the node."""
    start = period.story_time(139.5)
    user = kube.service_account("ci", "deployer")
    node, node_ip = world.nodes[0], world.node_ips[0]
    story = Story("kubernetes-node-breakout", "Privileged pod and a shell on a cluster node",
                  "The deployment pipeline's service account, used from the address that "
                  "cloned the repositories, started a privileged pod with the node's root "
                  "file system mounted and opened a reverse shell from the node.", "critical",
                  start)
    sources = [INTRUDER_CODE]
    story.add(kube.SOURCE, start, kube.audit(
        world, rng, start, user, "list", "secrets", code=403, sources=sources,
        agent=kube.KUBECTL_LINUX, query="?limit=500"))
    pod = {
        "kind": "Pod", "apiVersion": "v1",
        "metadata": {"name": "debug-shell", "namespace": "payments",
                     "labels": {"app": "debug-shell"}},
        "spec": {
            "hostPID": True, "hostNetwork": True, "nodeName": node,
            "restartPolicy": "Never",
            "containers": [{"name": "shell", "image": "registry.packages.example/tools/shell:1.4",
                            "command": ["sleep", "86400"],
                            "securityContext": {"privileged": True},
                            "volumeMounts": [{"name": "host", "mountPath": "/host"}]}],
            "volumes": [{"name": "host", "hostPath": {"path": "/", "type": "Directory"}}]}}
    story.add(kube.SOURCE, start + 95, kube.audit(
        world, rng, start + 95, user, "create", "pods", "payments", "debug-shell", code=201,
        sources=sources, agent=kube.KUBECTL_LINUX, request_object=pod))
    story.step(start + 95, kube.SOURCE, "Privileged pod with the node's root mounted",
               "_type=k8s:audit verb=create objectRef.resource=pods objectRef.namespace=payments "
               "user.username=\"%s\"" % user["username"])
    story.add(kube.SOURCE, start + 170, kube.audit(
        world, rng, start + 170, user, "create", "pods", "payments", "debug-shell", "exec",
        code=101, sources=sources, agent=kube.KUBECTL_LINUX,
        query="?command=chroot&command=%2Fhost&command=bash&container=shell&stdin=true&tty=true"))
    story.step(start + 170, kube.SOURCE, "Shell opened in the pod",
               "_type=k8s:audit objectRef.subresource=exec objectRef.name=debug-shell")
    story.add(osquery.SOURCE, start + 215, osquery.process(
        start + 215, node, "/tmp/.kube-cache/agent", "0", 48211, 47990,
        "/tmp/.kube-cache/agent --quiet"))
    story.add(osquery.SOURCE, start + 232, osquery.connection(
        start + 232, node, "/usr/bin/bash", "0", 48240, node_ip, 46822, INTRUDER_CODE, 4444))
    story.step(start + 232, osquery.SOURCE, "bash on the node connects out to the intruder",
               "_type=osquery:results hostIdentifier=%s columns.remote_address=%s"
               % (node, INTRUDER_CODE))
    interface = world.interfaces[0]
    for minute in range(4, 16):
        moment = start + minute * 60
        packets = 40 + int(rng.random() * 300)
        story.add(flow.SOURCE, moment, (w.ACCOUNT_PROD, flow.line(
            w.ACCOUNT_PROD, interface, node_ip, INTRUDER_CODE, 46822, 4444, 6, packets,
            packets * (300 + int(rng.random() * 900)), int(moment) // 60 * 60)))
    story.step(start + 240, flow.SOURCE, "The flow logs show the connection leaving the VPC",
               "_type=aws:vpcflow dstaddr=%s dstport=4444 "
               "| stats sum(bytes) as bytes, count() as records by srcaddr" % INTRUDER_CODE)
    story.rules = ["k8s.serviceaccount.used-from-public-address",
                   "k8s.pod.privileged-container-created", "k8s.pod.sensitive-hostpath-mount",
                   "k8s.pod.host-pid-or-ipc", "k8s.pod.host-network", "k8s.pod.exec",
                   "k8s.pod.exec-attack-tool-command",
                   "correlation.kubernetes.privilege-escalation-signals",
                   "endpoint.osquery.process-running-from-temporary-directory",
                   "endpoint.osquery.shell-or-netcat-outbound-connection",
                   "network.flow.outbound-uncommon-port", "aws.vpc.mining-pool-port-connection"]
    return story


def _tunnel(world: w.World, rng: Any, period: Period) -> Story:
    """A workstation sends data out through DNS lookups under a domain nobody else uses."""
    start = period.story_time(56)
    owner = world.workstation_owner
    story = Story("dns-tunnel", "DNS tunneling from a workstation",
                  "A program started from /tmp on %s's workstation and sent 260 long, unique "
                  "lookups under %s in 25 minutes, most of them TXT." % (owner.name, TUNNEL_DOMAIN),
                  "high", start)
    story.add(osquery.SOURCE, start, osquery.process(
        start, owner.laptop, "/tmp/.cache-x11/dnsupd", "1000", 30412, 2211,
        "/tmp/.cache-x11/dnsupd -d %s" % TUNNEL_DOMAIN))
    story.step(start, osquery.SOURCE, "A program started from /tmp",
               "_type=osquery:results hostIdentifier=%s columns.path=/tmp/*" % owner.laptop)
    clock = start + 45.0
    for number in range(260):
        label = w.text_from(rng, w.BASE32.lower(), 52)
        name = "%s.%d.%s" % (label, number % 4, TUNNEL_DOMAIN)
        if number % 5 < 3:
            line = zeek.query(rng, clock, owner.laptop_ip, name, "TXT", answers=[
                "TXT 120 %s" % w.text_from(rng, w.ALNUM, 119)], ttl=1.0)
        else:
            line = zeek.query(rng, clock, owner.laptop_ip, name, "A",
                              answers=["192.0.2.%d" % (1 + int(rng.random() * 250))], ttl=1.0)
        story.add(zeek.SOURCE, clock, line)
        clock += 3.5 + rng.random() * 4.5
    story.step(start + 45, zeek.SOURCE, "Long, unique names under one rare domain",
               "_type=zeek:dns query=*.%s | stats count() as lookups, dc(query) as names "
               "by id.orig_h, qtype_name" % TUNNEL_DOMAIN)
    story.rules = ["endpoint.osquery.process-running-from-temporary-directory",
                   "network.dns.long-label-queries", "network.dns.unique-subdomain-volume",
                   "network.dns.txt-or-null-query-volume",
                   "correlation.network.dns-command-and-control-indicators"]
    return story


def _finance(world: w.World, rng: Any, period: Period) -> Story:
    """A finance account used from another continent minutes after its owner."""
    start = period.story_time(3.5)
    victim = world.controller
    place = w.ELSEWHERE["sao-paulo"]
    story = Story("finance-account-impossible-travel",
                  "Finance account used from two continents within minutes",
                  "%s signed in from Boston and, twenty minutes later, from Sao Paulo. The "
                  "second session opened the finance vault in 1Password, forwarded her mail "
                  "to an outside address and downloaded 64 files from Drive." % victim.name,
                  "high", start - 45)
    home = victim.home_ip
    there = {"address": INTRUDER_MAIL, "geo": w.elsewhere_geo("sao-paulo"),
             "agent": WINDOWS_FIREFOX, "network": "example mobile"}
    story.add(okta.SOURCE, start - 1260, okta.session_start(world, rng, start - 1260, victim,
                                                            address=home))
    story.add(okta.SOURCE, start - 45, okta.session_start(world, rng, start - 45, victim,
                                                          "SUCCESS", NEW_EVERYTHING, **there))
    story.add(okta.SOURCE, start - 20, okta.sso(world, rng, start - 20, victim, w.OKTA_APPS[1],
                                                **there))
    story.step(start - 45, okta.SOURCE, "Okta session from Sao Paulo, 20 minutes after Boston",
               "_type=okta:system eventType=user.session.start actor.alternateId=%s "
               "| stats count() by client.ipAddress, client.geographicalContext.country"
               % victim.email)
    story.add(google.SOURCE, start - 1200, google.login(world, rng, start - 1200, victim, home))
    story.add(onepassword.SOURCE, start - 1150, onepassword.sign_in(
        world, rng, start - 1150, victim, home, victim.place()))
    story.add(google.SOURCE, start, google.login(world, rng, start, victim, INTRUDER_MAIL,
                                                 suspicious=True))
    story.add(google.SOURCE, start + 2, google.activity(
        world, rng, start + 2, "login", victim, INTRUDER_MAIL, [{
            "type": "login", "name": "suspicious_login",
            "parameters": [{"name": "login_timestamp", "intValue": str(int(start) * 1000000)},
                           {"name": "affected_email_address", "value": victim.email}]}]))
    story.step(start, google.SOURCE, "Google sign-in from Sao Paulo, 20 minutes after Boston",
               "_type=google:workspace id.applicationName=login actor.email=%s "
               "| stats count() by ipAddress, events.name" % victim.email)
    story.add(onepassword.SOURCE, start + 180, onepassword.sign_in(
        world, rng, start + 180, victim, INTRUDER_MAIL, place, app="1Password for Web"))
    story.step(start + 180, onepassword.SOURCE, "1Password sign-in from the same address",
               "_type=1password:events target_user.email=%s "
               "| stats count() by location.country, client.ip_address" % victim.email)
    story.add(slack.SOURCE, start + 240, slack.entry(
        world, rng, start + 240, "anomaly", victim, {"type": "user", "user": slack.user(victim)},
        INTRUDER_MAIL, WINDOWS_FIREFOX,
        details={"reason": ["asn", "ip_address"], "previous_ip_address": home,
                 "previous_ua": w.CHROME}))
    story.step(start + 240, slack.SOURCE, "Slack flags the session for a new network",
               "_type=slack:audit action=anomaly actor.user.email=%s" % victim.email)
    vault = onepassword.vault_id(world, "Finance")
    clock = start + 300.0
    for number in range(34):
        item = w.token(w.BASE32.lower(), 26, world.seed, "finance-item", number)
        story.add(onepassword.SOURCE, clock, onepassword.item_usage(
            world, rng, clock, victim, INTRUDER_MAIL, place,
            "reveal" if number % 3 else "secure-copy", vault, item, "1Password for Web"))
        clock += 6 + rng.random() * 9
    story.step(start + 300, onepassword.SOURCE, "34 items of the finance vault revealed or copied",
               "_type=1password:events user.email=%s action=(reveal secure-copy) "
               "client.ip_address=%s | stats dc(item_uuid) as items, count() as uses by action"
               % (victim.email, INTRUDER_MAIL))
    story.add(google.SOURCE, start + 610, google.activity(
        world, rng, start + 610, "user_accounts", victim, INTRUDER_MAIL, [{
            "type": "email_forwarding_change", "name": "email_forwarding_out_of_domain",
            "parameters": [{"name": "email_forwarding_destination_address",
                            "value": "olivia.brown.archive@mailbox.example"}]}]))
    story.step(start + 610, google.SOURCE, "Mail forwarded to an outside address",
               "_type=google:workspace events.name=email_forwarding_out_of_domain")
    clock = start + 840.0
    titles = ("Payroll", "Bank statement", "Board deck", "Audit workpaper", "Vendor contract",
              "Cap table", "Forecast", "Invoice run")
    for number in range(64):
        doc = google.document(world, rng, victim, "%s %02d" % (titles[number % len(titles)],
                                                               number + 1))
        story.add(google.SOURCE, clock, google.drive(world, rng, clock, victim, INTRUDER_MAIL,
                                                     "download", doc))
        clock += 4 + rng.random() * 6
    story.step(start + 840, google.SOURCE, "64 finance files downloaded from Drive",
               "_type=google:workspace id.applicationName=drive events.name=download "
               "ipAddress=%s | stats count() as downloads by actor.email" % INTRUDER_MAIL)
    story.rules = ["okta.signin-new-device-and-new-country",
                   "okta.impossible-travel", "okta.session-used-from-two-countries",
                   "okta.correlation.multiple-takeover-signals",
                   "google-workspace.suspicious-login",
                   "google-workspace.mail-forwarding-out-of-domain",
                   "google-workspace.drive-mass-download",
                   "onepassword.signin-from-distant-locations", "onepassword.item-reveal-burst",
                   "cross.auth.sign-in-from-multiple-countries",
                   "slack.anomaly-session-takeover-signals"]
    if start - period.start >= FIRST_SEEN_HISTORY:
        # A first-seen rule calls a country new only for someone it has watched for a
        # week (`learning: 7d`): a shorter demo has no such alert.
        story.rules.insert(0, "okta.signin-from-new-country")
    return story


def build(world: w.World, rng: Any, period: Period) -> List[Story]:
    """The five stories, oldest first."""
    return [make(world, rng, period)
            for make in (_takeover, _token, _cluster, _tunnel, _finance)]


def routine(world: w.World, rng: Any, period: Period) -> Dict[str, List[Tuple[float, Any]]]:
    """Everyday things that raise a minor alert, a few on each day of the period, so that
    the alert queue has a history and not only the five stories: console sign-ins
    (informational), an engineer running a command in a pod (low) and a Lambda function
    updated by hand (medium). The same days get the small failures every company has (a
    denied AWS call, a forbidden read of a secret, a mistyped password, a name that does
    not resolve) and a repository shared with a teammate, which raise nothing and keep
    the failure and sensitive-change panels of the dashboards from being empty. One
    source also gets a few lines its reader cannot use. `{source: [(moment, record)]}`."""
    out: Dict[str, List[Tuple[float, Any]]] = {trail.SOURCE: [], kube.SOURCE: [],
                                               okta.SOURCE: [], zeek.SOURCE: [],
                                               github.SOURCE: [], osquery.SOURCE: []}

    def working_hour(day: int) -> float:
        return day + (14 + 6.5 * rng.random()) * 3600        # the Boston working day

    for number, day in enumerate(period.days_list()):
        weekend = time.gmtime(day).tm_wday >= 5
        for _ in range(1 if weekend else 2 + int(rng.random() * 2)):
            person = w.pick(rng, world.technical)
            role = person.aws_role or "DeveloperAccess"
            account = w.ACCOUNT_PROD if role == "AdministratorAccess" else w.ACCOUNT_STAGING
            moment = working_hour(day)
            out[trail.SOURCE].append((moment, (account, w.REGION, trail.console_login(
                world, rng, moment, person, account, role, person.address(True)))))
        if not weekend and number % 2 == 0:
            person = w.pick(rng, world.platform)
            namespace, workload = kube._workload(rng)
            moment = working_hour(day)
            out[kube.SOURCE].append((moment, kube.audit(
                world, rng, moment, kube.person_user(world, person), "create", "pods",
                namespace, kube.pod_name(rng, workload), "exec", code=101,
                sources=[person.address(True)],
                agent=kube.KUBECTL_LINUX if person.linux else kube.KUBECTL,
                query="?command=printenv&container=app&stdin=false&tty=false")))
        if not weekend and number % 3 == 1:
            person = w.pick(rng, world.platform)
            moment = working_hour(day)
            identity = trail.sso_identity(world, person, w.ACCOUNT_STAGING,
                                          "AdministratorAccess", moment)
            out[trail.SOURCE].append((moment, (w.ACCOUNT_STAGING, w.REGION, trail.record(
                world, rng, moment, identity, "lambda.amazonaws.com",
                "UpdateFunctionCode20150331v2", w.ACCOUNT_STAGING, person.address(True),
                trail.CLI, w.REGION,
                params={"functionName": "%s-worker" % trail._service(rng), "publish": False},
                read_only=False))))
        # A developer asks production for something their role may not read.
        person = w.pick(rng, [one for one in world.technical
                              if one.aws_role == "DeveloperAccess"] or world.technical)
        moment = working_hour(day)
        identity = trail.sso_identity(world, person, w.ACCOUNT_PROD, "DeveloperAccess", moment)
        out[trail.SOURCE].append((moment, (w.ACCOUNT_PROD, w.REGION, trail.record(
            world, rng, moment, identity, "ssm.amazonaws.com", "GetParameter", w.ACCOUNT_PROD,
            person.address(True), trail.CLI, w.REGION,
            params={"name": "/apps/%s/database-url" % trail._service(rng),
                    "withDecryption": True},
            error=("AccessDenied", "User: %s is not authorized to perform: ssm:GetParameter "
                                   "because no identity-based policy allows it"
                   % identity["arn"])))))
        # The same person looks for a secret in a namespace that is not theirs.
        moment += 240 + rng.random() * 900
        namespace, _ = kube._workload(rng)
        out[kube.SOURCE].append((moment, kube.audit(
            world, rng, moment, kube.person_user(world, person), "list", "secrets", namespace,
            code=403, sources=[person.address(True)],
            agent=kube.KUBECTL_LINUX if person.linux else kube.KUBECTL, query="?limit=500")))
        # Someone mistypes a password, then gets it right.
        for _ in range(1 if weekend else 2):
            person = w.pick(rng, world.people)
            moment = working_hour(day)
            out[okta.SOURCE].append((moment, okta.session_start(world, rng, moment, person,
                                                                "FAILURE")))
            out[okta.SOURCE].append((moment + 14 + rng.random() * 20, okta.session_start(
                world, rng, moment + 20, person)))
        # A teammate is given write access to a repository: a sensitive change, no alert.
        if not weekend and number % 3 == 1:
            lead = w.pick(rng, world.technical)
            member = w.pick(rng, [person for person in world.technical if person is not lead])
            moment = working_hour(day)
            out[github.SOURCE].append((moment, github.entry(
                world, rng, moment, "repo.add_member", lead.github, lead.github_id,
                lead.address(True), lead.place()[3], w.FIREFOX if lead.linux else w.CHROME,
                {"repo": w.pick(rng, github.repos_of(world, lead)), "user": member.github,
                 "permission": "write", "visibility": "private"})))
        # A laptop asks for an internal name with the search suffix added twice.
        person = w.pick(rng, world.people)
        moment = working_hour(day)
        out[zeek.SOURCE].append((moment, zeek.query(
            rng, moment, person.laptop_ip,
            "%s.corp.%s.corp.%s" % (w.pick(rng, ("wiki", "git", "intranet")), w.DOMAIN,
                                    w.DOMAIN), "A", "NXDOMAIN")))
    # The controller signs in from home when the period starts and every working
    # morning. That is the history a first-seen rule needs before it can call another
    # country new for her.
    moment = period.start + 1200.0
    out[okta.SOURCE].append((moment, okta.session_start(
        world, rng, moment, world.controller, address=world.controller.home_ip)))
    for day in period.days_list():
        if time.gmtime(day).tm_wday < 5:
            moment = day + (13.2 + 0.6 * rng.random()) * 3600
            out[okta.SOURCE].append((moment, okta.session_start(
                world, rng, moment, world.controller, address=world.controller.home_ip)))
    # Lines the osquery reader cannot use, which the connection lists as skipped: a
    # result that stops half way, and the empty batch of a log forwarder. One of each
    # falls in the last hours, so that a short demo has both.
    for number, day in enumerate(period.days_list()):
        if number % 4 == 1:
            moment = working_hour(day)
            out[osquery.SOURCE].append((moment, osquery.cut_off(world, rng, moment)))
        if number % 5 == 2:
            out[osquery.SOURCE].append((working_hour(day), osquery.EMPTY_BATCH))
    moment = period.end - 3.2 * 3600
    out[osquery.SOURCE].append((moment, osquery.cut_off(world, rng, moment)))
    out[osquery.SOURCE].append((period.end - 7.4 * 3600, osquery.EMPTY_BATCH))
    return out
