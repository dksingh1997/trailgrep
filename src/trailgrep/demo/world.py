"""The fictional company behind the demo data: Example Corp.

Everything here is made up. Public addresses come from the documentation ranges
(`198.51.100.0/24` for the company and its people, `203.0.113.0/24` for outsiders,
`192.0.2.0/24` for partner services), internal ones from `10.0.0.0/8`, account numbers
are the ones AWS uses in its own examples, and every name ends in `example.com` or a
reserved top-level domain.

`World(seed)` derives the people, their devices and the cloud estate from the seed, so the
same seed always gives the same company.
"""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

DOMAIN = "example.com"
COMPANY = "Example Corp"
GITHUB_ORG = "example-corp"
GITHUB_ENTERPRISE = "example-enterprise"
GOOGLE_CUSTOMER = "C01exmpl2"
SLACK_ENTERPRISE = {"type": "enterprise", "id": "E0EXAMPLE01", "name": COMPANY,
                    "domain": "example-corp"}
SLACK_WORKSPACE = {"type": "workspace", "id": "T0EXAMPLE01", "name": "Example Engineering",
                   "domain": "example-eng"}
AWS_ORG = "o-exmpl7a2b9c"
# The two account ids AWS uses in its own documentation. Nothing else is used.
ACCOUNT_PROD = "123456789012"
ACCOUNT_STAGING = "111122223333"
ACCOUNTS = {ACCOUNT_PROD: "prod", ACCOUNT_STAGING: "staging"}
REGION = "us-east-1"
REGION_EU = "eu-west-1"
CLUSTER = "prod-use1"
ZEEK_SENSOR = "zeek-bos-01"
DNS_RESOLVER = "10.20.0.2"

CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
SAFARI = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/18.1 Safari/605.1.15")

# city, state, country, ISO code, latitude, longitude, hours from UTC, office address
OFFICES = (
    ("Boston", "Massachusetts", "United States", "US", 42.3601, -71.0589, -5, "198.51.100.10"),
    ("Austin", "Texas", "United States", "US", 30.2672, -97.7431, -6, "198.51.100.40"),
    ("Dublin", "Leinster", "Ireland", "IE", 53.3331, -6.2489, 0, "198.51.100.70"),
)

# Places the intruders in the stories connect from.
ELSEWHERE = {
    "amsterdam": ("Amsterdam", "North Holland", "Netherlands", "NL", 52.3824, 4.8995),
    "singapore": ("Singapore", None, "Singapore", "SG", 1.3521, 103.8198),
    "sao-paulo": ("Sao Paulo", "Sao Paulo", "Brazil", "BR", -23.5505, -46.6333),
}

# first name, last name, department, title, office
_PEOPLE = (
    ("Maya", "Patel", "platform", "Staff Site Reliability Engineer", 0),
    ("Tomas", "Novak", "platform", "Site Reliability Engineer", 0),
    ("Priya", "Raman", "platform", "Platform Engineer", 1),
    ("Ben", "Carter", "platform", "Platform Engineer", 0),
    ("Aiko", "Tanaka", "platform", "Site Reliability Engineer", 2),
    ("Daniel", "Kim", "engineering", "Senior Software Engineer", 0),
    ("Sofia", "Rossi", "engineering", "Software Engineer", 0),
    ("Liam", "Murphy", "engineering", "Software Engineer", 2),
    ("Noah", "Fischer", "engineering", "Software Engineer", 1),
    ("Emma", "Larsen", "engineering", "Engineering Manager", 0),
    ("Lucas", "Silva", "engineering", "Software Engineer", 1),
    ("Zoe", "Martin", "engineering", "Software Engineer", 0),
    ("Ethan", "Brooks", "engineering", "Senior Software Engineer", 1),
    ("Chloe", "Dubois", "engineering", "Software Engineer", 2),
    ("Ravi", "Menon", "engineering", "Software Engineer", 0),
    ("Hannah", "Weber", "engineering", "Software Engineer", 2),
    ("Omar", "Haddad", "engineering", "Mobile Engineer", 0),
    ("Grace", "Liu", "engineering", "Frontend Engineer", 1),
    ("Nina", "Petrova", "security", "Head of Security", 0),
    ("Marcus", "Reed", "security", "Security Engineer", 0),
    ("Ines", "Costa", "security", "Security Analyst", 2),
    ("Erin", "Walsh", "it", "IT Administrator", 0),
    ("Jonas", "Berg", "it", "IT Support Specialist", 2),
    ("Yuki", "Sato", "data", "Data Engineer", 0),
    ("Amara", "Okafor", "data", "Data Analyst", 1),
    ("Olivia", "Brown", "finance", "Financial Controller", 0),
    ("Peter", "Hale", "finance", "Accountant", 0),
    ("Laura", "Stein", "finance", "Financial Analyst", 1),
    ("Victor", "Ruiz", "finance", "Payroll Specialist", 0),
    ("Jack", "Turner", "sales", "Account Executive", 1),
    ("Mia", "Lopez", "sales", "Account Executive", 1),
    ("Henry", "Adler", "sales", "Sales Director", 0),
    ("Isla", "Morgan", "sales", "Sales Development Representative", 2),
    ("Leo", "Bianchi", "sales", "Solutions Engineer", 0),
    ("Sarah", "Cohen", "people", "Head of People", 0),
    ("Tariq", "Mansour", "people", "Recruiter", 1),
    ("Kate", "Nolan", "support", "Support Engineer", 2),
    ("Sam", "Ortiz", "support", "Support Engineer", 1),
    ("Helen", "Park", "executive", "Chief Executive Officer", 0),
    ("David", "Stone", "executive", "Chief Technology Officer", 0),
)

TECHNICAL = ("platform", "engineering", "security", "data")

REPOSITORIES = (
    "web-app", "payments-api", "billing-service", "identity-service", "mobile-ios",
    "mobile-android", "infra-terraform", "k8s-manifests", "data-pipeline", "analytics-models",
    "design-system", "docs-site", "internal-tools", "notification-service", "search-service",
    "ledger", "fraud-rules", "partner-gateway", "customer-portal", "admin-console",
    "release-tooling", "ci-images", "secrets-bootstrap", "sdk-python", "sdk-typescript",
    "load-tests", "incident-runbooks", "feature-flags", "audit-exporter", "email-templates",
    "pricing-engine", "reporting-jobs", "warehouse-dbt", "edge-config", "status-page",
    "onboarding-flow",
)

BUCKETS = (
    "example-corp-app-assets", "example-corp-uploads", "example-corp-data-lake",
    "example-corp-build-artifacts", "example-corp-reports",
)
BACKUP_BUCKET = "example-corp-db-backups"
TRAIL_BUCKET = "example-corp-cloudtrail-logs"
TRAIL_NAME = "example-org-trail"

NAMESPACES = ("payments", "web", "data", "ingress", "monitoring", "ci")
WORKLOADS = {
    "payments": ("payments-api", "ledger", "fraud-rules"),
    "web": ("web-app", "customer-portal", "admin-console"),
    "data": ("data-pipeline", "reporting-jobs"),
    "ingress": ("ingress-nginx",),
    "monitoring": ("prometheus", "grafana", "alertmanager"),
    "ci": ("actions-runner",),
}

OKTA_APPS = (
    ("0oa1exampleAWS0001d7", "AWS IAM Identity Center", "amazon_aws_sso"),
    ("0oa2exampleGWS0002d7", "Google Workspace", "google"),
    ("0oa3exampleSLK0003d7", "Slack", "slack"),
    ("0oa4exampleGHB0004d7", "GitHub Enterprise Cloud", "githubcloud"),
    ("0oa5example1PW0005d7", "1Password Business", "1password"),
    ("0oa6exampleHRS0006d7", "People Portal", "saml_generic"),
)

# Names the company's machines look up all day. Vendor endpoints the stack would really
# talk to, plus partner and content names under reserved domains.
# Every name is under example.com or the reserved .example top-level domain.
DNS_NAMES = (
    "sso.example.com", "git.example.com", "api.git.example.com", "chat.example.com",
    "wss.chat.example.com", "mail.example.com", "apis.cloud.example", "accounts.example.com",
    "docs.example.com", "vault.example.com", "sts.cloud.example", "storage.cloud.example",
    "compute.cloud.example", "console.cloud.example", "www.example.com",
    "app.example.com", "api.example.com", "status.example.com", "intranet.corp.example.com",
    "wiki.corp.example.com", "git.corp.example.com", "payroll.partner.example",
    "cdn.media.example", "updates.vendor.example", "time.clock.example", "ocsp.pki.example",
    "telemetry.editor.example", "registry.packages.example", "fonts.static.example",
    "maps.geo.example", "video.meet.example", "news.daily.example", "crm.sales.example",
    "tickets.helpdesk.example", "calendar.office.example", "files.office.example",
)


def digest(*parts: Any) -> bytes:
    """A stable hash of the parts; the source of every derived identifier."""
    return hashlib.sha256("\x1f".join(str(part) for part in parts).encode("utf-8")).digest()


def token(alphabet: str, length: int, *parts: Any) -> str:
    """`length` characters of `alphabet`, derived from the parts."""
    out: List[str] = []
    counter = 0
    while len(out) < length:
        for byte in digest(counter, *parts):
            out.append(alphabet[byte % len(alphabet)])
            if len(out) == length:
                break
        counter += 1
    return "".join(out)


ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
UPPER = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
HEX = "0123456789abcdef"
DIGITS = "0123456789"


class Person(object):
    """One employee with the identifiers each system knows them by."""

    __slots__ = ("index", "first", "last", "name", "email", "department", "title", "office",
                 "okta_id", "slack_id", "google_id", "onepassword_id", "github", "github_id",
                 "laptop", "laptop_ip", "home_ip", "linux", "aws_role", "unix_user")

    def __init__(self, index: int, row: Tuple[str, str, str, str, int], seed: Any) -> None:
        first, last, department, title, office = row
        self.index = index
        self.first, self.last = first, last
        self.name = "%s %s" % (first, last)
        handle = (first[0] + last).lower()
        self.unix_user = handle
        self.email = "%s.%s@%s" % (first.lower(), last.lower(), DOMAIN)
        self.department, self.title, self.office = department, title, office
        self.okta_id = "00u" + token(ALNUM, 14, seed, "okta", self.email) + "5d7"
        self.slack_id = "W0" + token(UPPER, 9, seed, "slack", self.email)
        self.google_id = "1" + token(DIGITS, 20, seed, "google", self.email)
        self.onepassword_id = token(BASE32, 26, seed, "1password", self.email)
        technical = department in TECHNICAL
        self.github = "%s-example" % handle if technical else None
        self.github_id = 1000001 + index
        # Every fourth technical person works on a Linux workstation, the rest on a Mac.
        self.linux = technical and index % 4 == 3
        self.laptop = "%s-%s.corp.%s" % ("ws" if self.linux else "mbp", handle, DOMAIN)
        self.laptop_ip = "10.20.%d.%d" % (office + 1, 20 + index)
        self.home_ip = "198.51.100.%d" % (100 + index)
        self.aws_role = {"platform": "AdministratorAccess", "engineering": "DeveloperAccess",
                         "security": "SecurityAudit", "data": "DataEngineer"}.get(department)

    def place(self) -> Tuple[Any, ...]:
        return OFFICES[self.office]

    def address(self, at_office: bool) -> str:
        """The public address this person's traffic comes from."""
        return OFFICES[self.office][7] if at_office else self.home_ip


class World(object):
    """The company: people, accounts, hosts and names, all derived from `seed`."""

    def __init__(self, seed: Any = 1) -> None:
        self.seed = seed
        self.people = [Person(index, row, seed) for index, row in enumerate(_PEOPLE)]
        self.by_email = {person.email: person for person in self.people}
        self.technical = [person for person in self.people if person.department in TECHNICAL]
        self.platform = [person for person in self.people if person.department == "platform"]
        self.admins = [person for person in self.people if person.department == "it"]
        self.nodes = ["ip-10-0-%d-%d.ec2.internal" % (1 + index % 3, 11 + 7 * index)
                      for index in range(6)]
        self.node_ips = ["10.0.%d.%d" % (1 + index % 3, 11 + 7 * index) for index in range(6)]
        self.interfaces = ["eni-0" + token(HEX, 16, seed, "eni", index) for index in range(14)]
        self.instance_ids = ["i-0" + token(HEX, 16, seed, "instance", index)
                             for index in range(6)]
        self.repositories = ["%s/%s" % (GITHUB_ORG, name) for name in REPOSITORIES]
        self.sso_suffix = token(HEX, 16, seed, "sso")
        # The people the stories happen to.
        self.sre = self.by_email["maya.patel@" + DOMAIN]
        self.developer = self.by_email["daniel.kim@" + DOMAIN]
        self.controller = self.by_email["olivia.brown@" + DOMAIN]
        self.workstation_owner = next(person for person in self.technical
                                      if person.linux and person.department == "engineering")

    def person(self, email: str) -> Person:
        return self.by_email[email]

    def sso_role(self, name: str) -> str:
        return "AWSReservedSSO_%s_%s" % (name, self.sso_suffix)

    def role_id(self, account: str, name: str) -> str:
        return "AROA" + token(UPPER, 17, self.seed, "role", account, name)

    def geo(self, person: Person) -> Dict[str, Any]:
        """Okta's `geographicalContext` for where a person works."""
        city, state, country, _, lat, lon = person.place()[:6]
        return {"city": city, "state": state, "country": country,
                "postalCode": None, "geolocation": {"lat": lat, "lon": lon}}


def elsewhere_geo(name: str) -> Dict[str, Any]:
    city, state, country, _, lat, lon = ELSEWHERE[name]
    return {"city": city, "state": state, "country": country, "postalCode": None,
            "geolocation": {"lat": lat, "lon": lon}}


def pick(rng: Any, items: Sequence[Any]) -> Any:
    """One item, chosen with `rng.random()` only, so the choice is stable."""
    return items[int(rng.random() * len(items))]


def weighted(rng: Any, items: Sequence[Tuple[Any, float]]) -> Any:
    """One of `(value, weight)` pairs."""
    total = 0.0
    for _, weight in items:
        total += weight
    mark = rng.random() * total
    for value, weight in items:
        mark -= weight
        if mark < 0:
            return value
    return items[-1][0]


def uuid_from(rng: Any) -> str:
    """A version 4 UUID drawn from `rng`."""
    bits = rng.getrandbits(128)
    text = "%032x" % bits
    return "%s-%s-4%s-%s%s-%s" % (text[:8], text[8:12], text[13:16], "89ab"[bits & 3],
                                  text[17:20], text[20:32])


def uuid_from_text(*parts: Any) -> str:
    """A UUID that is always the same for the same parts."""
    text = digest(*parts).hex()
    return "%s-%s-4%s-8%s-%s" % (text[:8], text[8:12], text[13:16], text[17:20], text[20:32])


def hex_from(rng: Any, length: int) -> str:
    return ("%0" + str(length) + "x") % rng.getrandbits(4 * length)


def text_from(rng: Any, alphabet: str, length: int) -> str:
    return "".join(alphabet[int(rng.random() * len(alphabet))] for _ in range(length))


def optional(value: Optional[Any], default: Any) -> Any:
    return default if value is None else value
