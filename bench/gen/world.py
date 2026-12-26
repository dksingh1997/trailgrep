"""The world model: one fictional company, built from a seed.

Everything the three log sources mention comes from here, so the same employee has the
same email, IP addresses and user agents in CloudTrail, Okta and GitHub events.

All values are fake on purpose: the domain is example.com, AWS account ids repeat digit
groups (111122223333), and IP addresses come from documentation, benchmarking and
shared-address ranges that are never routed on the internet:

- offices and VPN: 203.0.113.0/24 (TEST-NET-3)
- employees at home: 198.18.0.0/16 (benchmarking), mobile: 100.64.0.0/10 (shared space)
- company servers and NAT gateways: 198.19.0.0/16 (benchmarking)
- attackers: 198.51.100.0/24 and 192.0.2.0/24 (TEST-NET-2 and TEST-NET-1)
- inside VPCs: 10.0.0.0/8
"""

from __future__ import annotations

import base64
import hashlib
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .rng import (
    Weighted,
    between,
    make_rng,
    pick,
    rand_hex,
    stable_b32,
    stable_b62,
    stable_hex,
    zipf_weights,
)

DOMAIN = "example.com"
COMPANY = "Example Corp"
GITHUB_ORG = "example-corp"
GITHUB_ENTERPRISE = "example-corp-enterprise"
REGIONS = (
    "us-east-1",
    "us-west-2",
    "eu-west-1",
    "eu-central-1",
    "ap-southeast-2",
    "ap-northeast-1",
)
HOME_REGION = "us-east-1"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

FIRST_NAMES = (
    "alex alice amara andre anika arjun ava ben bianca boris carla carlos chen chloe daniel "
    "diana diego elena eli emma ethan farah felix fiona gabriel grace hana hassan helen hugo "
    "ian ines isaac ivy jack jade james jana jonas julia kai kara kenji lara leo lena liam "
    "lina lucas luna maya marco maria mateo mei mia milan nadia naomi nate nina noah nora "
    "omar olga oscar paula pedro petra priya quinn rafael rania ravi rosa ruby sam sana sara "
    "sean sofia stefan tara theo tina tomas uma victor vera wei yara yuki zane zoe"
).split()

LAST_NAMES = (
    "abbott adler aguilar ahmed almeida andersson arslan bajwa banerjee barros becker "
    "bianchi blanco bose bright calder castell chaudry cheng cortez dalton demir desai "
    "dubois ekstrom falk farrow ferrand fischer fontaine galvez garner gill hale haddad "
    "hartley hayashi holt horvat ibarra imai iyer jansen jarvis joshi kader kaplan kato "
    "keane kimura klein kovac kruger lambert larsen leclerc lindqvist lowell marchetti "
    "marlow mbeki mendes moreau nakata navarro novak oduya okafor olsen ortega palmer "
    "pereira petrov quintero rahman ramos reyes rinaldi rossi saito sandoval santoro "
    "schuster sharma silva sorensen takeda tanaka thorne torres ueda vance varga vasquez "
    "vidal wagner weller whitlock yamada yilmaz zamora zeller ziegler"
).split()

# (city, state, country code, country, postal code, lat, lon, UTC offset, share of staff)
OFFICES = (
    ("San Francisco", "California", "US", "United States", "94105", 37.7898, -122.3942, -8.0, 22),
    ("New York", "New York", "US", "United States", "10001", 40.7506, -73.9972, -5.0, 16),
    ("Austin", "Texas", "US", "United States", "78701", 30.2711, -97.7437, -6.0, 8),
    ("Toronto", "Ontario", "CA", "Canada", "M5H 2N2", 43.6510, -79.3832, -5.0, 6),
    ("London", "England", "GB", "United Kingdom", "EC2A 4NE", 51.5226, -0.0847, 0.0, 12),
    ("Berlin", "Berlin", "DE", "Germany", "10115", 52.5321, 13.3849, 1.0, 7),
    ("Amsterdam", "North Holland", "NL", "Netherlands", "1012 JS", 52.3731, 4.8922, 1.0, 4),
    ("Bengaluru", "Karnataka", "IN", "India", "560001", 12.9719, 77.5937, 5.5, 12),
    ("Singapore", "Singapore", "SG", "Singapore", "048616", 1.2839, 103.8515, 8.0, 4),
    ("Sydney", "New South Wales", "AU", "Australia", "2000", -33.8688, 151.2093, 10.0, 6),
    ("Tokyo", "Tokyo", "JP", "Japan", "100-0005", 35.6812, 139.7671, 9.0, 3),
    ("Sao Paulo", "Sao Paulo", "BR", "Brazil", "01310-100", -23.5613, -46.6565, -3.0, 3),
)

# Places no employee works from. Attack scenarios log in from here.
ATTACKER_PLACES = (
    ("Bucharest", "Bucuresti", "RO", "Romania", "010011", 44.4268, 26.1025),
    ("Hanoi", "Hanoi", "VN", "Vietnam", "100000", 21.0278, 105.8342),
    ("Lagos", "Lagos", "NG", "Nigeria", "100001", 6.5244, 3.3792),
    ("Moscow", "Moscow", "RU", "Russia", "101000", 55.7558, 37.6173),
    ("Sofia", "Sofia-Capital", "BG", "Bulgaria", "1000", 42.6977, 23.3219),
    ("Jakarta", "Jakarta", "ID", "Indonesia", "10110", -6.2088, 106.8456),
    ("Istanbul", "Istanbul", "TR", "Turkey", "34000", 41.0082, 28.9784),
    ("Karachi", "Sindh", "PK", "Pakistan", "74000", 24.8607, 67.0011),
    ("Almaty", "Almaty", "KZ", "Kazakhstan", "050000", 43.2220, 76.8512),
    ("Chisinau", "Chisinau", "MD", "Moldova", "2001", 47.0105, 28.8638),
)

ISP_NAMES = (
    "Harbor Fiber",
    "Summit Cable",
    "Lakeside Broadband",
    "Meridian Mobile",
    "Orchard Net",
    "Bluebird Telecom",
    "Granite Communications",
    "Tidewater Internet",
    "Juniper Hill Networks",
    "Copperline",
    "Northgate Wireless",
    "Redwood Online",
)
HOSTING_NAMES = (
    "Example Hosting LLC",
    "Example VPS Networks",
    "Example Cloud Servers",
    "Example Datacenter BV",
)

# (department, share of staff, kind). Kinds: eng and data use AWS and GitHub, sec uses AWS,
# it administers Okta, biz uses Okta only.
DEPARTMENTS = (
    ("Engineering", 42, "eng"),
    ("Data", 6, "data"),
    ("Security", 3, "sec"),
    ("IT", 3, "it"),
    ("Product", 6, "biz"),
    ("Design", 3, "biz"),
    ("Sales", 12, "biz"),
    ("Marketing", 6, "biz"),
    ("Support", 8, "biz"),
    ("Finance", 5, "biz"),
    ("People", 3, "biz"),
    ("Legal", 3, "biz"),
)
ENG_TEAMS = (
    "platform",
    "payments",
    "checkout",
    "search",
    "identity",
    "mobile",
    "web",
    "infra",
    "sre",
    "growth",
    "billing",
    "notifications",
    "catalog",
    "fraud",
)
TITLES = {
    "eng": (
        "Software Engineer",
        "Senior Software Engineer",
        "Staff Engineer",
        "Engineering Manager",
        "Site Reliability Engineer",
    ),
    "data": ("Data Engineer", "Data Scientist", "Analytics Engineer"),
    "sec": ("Security Engineer", "Security Analyst"),
    "it": ("IT Administrator", "Systems Administrator"),
    "biz": ("Manager", "Specialist", "Analyst", "Coordinator", "Director", "Associate"),
}

MICROSERVICES = (
    "checkout payments ledger billing invoicing search catalog inventory pricing cart orders "
    "shipping returns notifications email sms push identity auth sessions profile accounts "
    "fraud risk kyc reporting analytics events ingest etl warehouse ml-features "
    "recommendations ranking media images thumbnails uploads cdn-config gateway edge router "
    "ratelimit config flags experiments audit compliance support-tools admin backoffice "
    "partner-api webhooks integrations scheduler workers queue cron exports imports sync geo "
    "maps tax currency loyalty promotions coupons reviews chat feed timeline graph metrics "
    "logging tracing alerts"
).split()

BUCKET_PURPOSES = (
    "logs",
    "data-lake",
    "artifacts",
    "backups",
    "static-assets",
    "terraform-state",
    "cloudtrail",
    "athena-results",
    "ml-training",
    "media-uploads",
    "exports",
    "config",
    "access-logs",
    "db-snapshots",
    "customer-documents",
    "billing-reports",
    "tmp",
    "audit-archive",
    "lambda-packages",
    "cdn-origin",
    "flow-logs",
    "emr-scratch",
)

PERMISSION_SETS = (
    "AdministratorAccess",
    "PowerUserAccess",
    "DeveloperAccess",
    "ReadOnlyAccess",
    "DataScientist",
    "SecurityAudit",
    "BillingAccess",
)

# (name, id, environment, share of CloudTrail volume, share of that volume made by people,
#  regions with weights)
ACCOUNTS = (
    ("example-mgmt", "111122223333", "mgmt", 2.0, 0.55, (("us-east-1", 1.0),)),
    (
        "example-prod",
        "444455556666",
        "prod",
        44.0,
        0.08,
        (("us-east-1", 0.5), ("us-west-2", 0.2), ("eu-west-1", 0.2), ("ap-southeast-2", 0.1)),
    ),
    (
        "example-staging",
        "777788889999",
        "staging",
        12.0,
        0.18,
        (("us-east-1", 0.7), ("us-west-2", 0.3)),
    ),
    (
        "example-dev",
        "222233334444",
        "dev",
        15.0,
        0.35,
        (("us-east-1", 0.6), ("us-west-2", 0.25), ("eu-west-1", 0.15)),
    ),
    ("example-data", "555566667777", "data", 15.0, 0.2, (("us-east-1", 0.75), ("eu-west-1", 0.25))),
    ("example-security", "888899990000", "security", 4.0, 0.25, (("us-east-1", 1.0),)),
    (
        "example-shared",
        "333344445555",
        "shared",
        6.0,
        0.15,
        (("us-east-1", 0.7), ("eu-central-1", 0.3)),
    ),
    (
        "example-sandbox",
        "666677778888",
        "sandbox",
        2.0,
        0.6,
        (("us-east-1", 0.6), ("ap-northeast-1", 0.4)),
    ),
)

OKTA_APPS = (
    "AWS IAM Identity Center",
    "GitHub Enterprise Cloud",
    "Google Workspace",
    "Slack",
    "Zoom",
    "Salesforce",
    "Workday",
    "PagerDuty",
    "Datadog",
    "Snowflake",
    "Figma",
    "Notion",
    "Linear",
    "Zendesk",
    "HubSpot",
    "DocuSign",
    "Box",
    "1Password",
    "Expensify",
    "Greenhouse",
    "Lattice",
    "Gusto",
    "NetSuite",
    "Looker",
    "Sentry",
    "Grafana",
    "Miro",
    "Loom",
    "Asana",
    "Calendly",
    "Gong",
    "Outreach",
    "LinkedIn Sales Navigator",
    "Intercom",
    "Mixpanel",
    "Amplitude",
    "LaunchDarkly",
    "CircleCI",
    "Terraform Cloud",
    "Vault",
    "Snyk",
    "SonarCloud",
    "Postman",
    "Lucidchart",
    "Airtable",
    "Typeform",
    "Mailchimp",
    "Stripe Dashboard",
    "Brex",
    "Ramp",
    "Carta",
    "Navan",
    "Culture Amp",
    "BambooHR",
    "KnowBe4",
    "Vanta",
    "Wiz",
    "CrowdStrike Falcon",
    "Tailscale",
    "Cloudflare",
    "Fastly",
    "New Relic",
    "Opsgenie Legacy",
    "Statuspage Legacy",
    "Internal Admin",
    "Backoffice",
    "Partner Portal",
    "Support Console",
    "Data Portal",
    "Wiki",
)
OKTA_GROUPS = (
    "Everyone",
    "Engineering",
    "Data",
    "Security",
    "IT",
    "Product",
    "Design",
    "Sales",
    "Marketing",
    "Support",
    "Finance",
    "People",
    "Legal",
    "Contractors",
    "Managers",
    "AWS-Prod-Admins",
    "AWS-Prod-ReadOnly",
    "AWS-Dev-PowerUsers",
    "AWS-Data-Scientists",
    "GitHub-Members",
    "GitHub-Owners",
    "VPN-Users",
    "On-Call",
    "Okta-Admins",
    "Helpdesk",
    "Office-SFO",
    "Office-NYC",
    "Office-LON",
    "Office-BLR",
    "Office-SYD",
    "Remote",
)

BROWSERS = (("CHROME", 62), ("FIREFOX", 12), ("SAFARI", 14), ("EDGE", 12))
DESKTOPS = (("Mac OS X", 58), ("Windows 10", 30), ("Linux", 12))


@dataclass
class Place:
    """A city with the fields Okta puts in `geographicalContext` and `securityContext`."""

    city: str
    state: str
    country: str
    country_name: str
    postal: str
    lat: float
    lon: float
    utc_offset: float = 0.0
    isp: str = ""
    asn: int = 0
    isp_domain: str = ""
    office_ips: List[str] = field(default_factory=list)


@dataclass
class Employee:
    idx: int
    first: str
    last: str
    email: str
    name: str
    okta_id: str
    department: str
    kind: str
    team: str
    title: str
    place: Place
    lat: float
    lon: float
    home_ip: str
    mobile_ip: str
    office_share: float
    work_start: float
    work_hours: float
    activity: float
    weekend: float
    browser: str
    os: str
    browser_ua: str
    cli_ua: str
    terraform_ua: str
    git_ua: str
    device_id: str
    okta_admin: bool = False
    github_login: str = ""
    github_id: int = 0
    github_token_id: int = 0
    github_hashed_token: str = ""
    aws: List[Tuple[int, str]] = field(default_factory=list)  # (account index, permission set)
    apps: List[int] = field(default_factory=list)
    repos: List[int] = field(default_factory=list)

    def usual_ips(self) -> List[str]:
        """Every address this person normally appears from."""
        return [self.home_ip, self.mobile_ip] + list(self.place.office_ips)


@dataclass
class Role:
    """An IAM role that software assumes."""

    name: str
    account: int
    kind: str  # ecs, lambda, node, deploy, vendor, data, monitor
    mix: str  # which service mix it calls (see cloudtrail.MIXES)
    role_id: str
    user_agent: str
    sessions: int  # how many distinct sessions (instances, tasks) exist at a time
    weight: float
    network: str  # nat, vpce or external
    service: str  # AWS service that assumes it, for example ecs-tasks.amazonaws.com
    noisy: Optional[Tuple[str, str]] = None  # (event source, error code) it keeps hitting
    ips: List[str] = field(default_factory=list)


@dataclass
class IamUser:
    """An IAM user with a long-lived access key, used by a tool outside AWS."""

    name: str
    account: int
    user_id: str
    arn: str
    access_keys: List[str]
    ips: List[str]
    user_agent: str
    mix: str
    weight: float


@dataclass
class Account:
    idx: int
    name: str
    id: str
    env: str
    weight: float
    human_share: float
    regions: Tuple[Tuple[str, float], ...]
    services: List[str] = field(default_factory=list)
    buckets: List[str] = field(default_factory=list)
    kms_keys: List[str] = field(default_factory=list)
    secrets: List[str] = field(default_factory=list)
    parameters: List[str] = field(default_factory=list)
    tables: List[str] = field(default_factory=list)
    functions: List[str] = field(default_factory=list)
    clusters: List[str] = field(default_factory=list)
    databases: List[str] = field(default_factory=list)
    trail: str = ""
    saml_provider: str = ""
    sso_roles: Dict[str, Tuple[str, str]] = field(
        default_factory=dict
    )  # set -> (role name, role id)
    roles: List[Role] = field(default_factory=list)
    iam_users: List[IamUser] = field(default_factory=list)
    nat_ips: Dict[str, List[str]] = field(default_factory=dict)
    vpc_endpoints: Dict[str, List[str]] = field(default_factory=dict)

    def sso_role_arn(self, permission_set: str) -> str:
        return "arn:aws:iam::%s:role/aws-reserved/sso.amazonaws.com/%s" % (
            self.id,
            self.sso_roles[permission_set][0],
        )

    def sso_session_arn(self, permission_set: str, email: str) -> str:
        return "arn:aws:sts::%s:assumed-role/%s/%s" % (
            self.id,
            self.sso_roles[permission_set][0],
            email,
        )


@dataclass
class Repo:
    idx: int
    name: str  # without the organisation
    id: int
    visibility: str  # private, internal or public
    team: str
    weight: float

    @property
    def full_name(self) -> str:
        return "%s/%s" % (GITHUB_ORG, self.name)


@dataclass
class OktaApp:
    idx: int
    label: str
    id: str
    sign_on: str
    weight: float


@dataclass
class World:
    seed: int
    places: List[Place]
    attacker_places: List[Place]
    employees: List[Employee]
    accounts: List[Account]
    repos: List[Repo]
    apps: List[OktaApp]
    groups: List[Tuple[str, str]]  # (name, id)
    bots: List[Tuple[str, int]]  # GitHub bot logins and ids
    vpn_ips: List[str]
    ci_ips: List[str]  # addresses of hosted CI runners
    github_org_id: int = 0
    github_business_id: int = 0
    identity_store: str = ""

    def account(self, name_or_env: str) -> Account:
        for account in self.accounts:
            if name_or_env in (account.name, account.env, account.id):
                return account
        raise KeyError(name_or_env)

    def app(self, label: str) -> OktaApp:
        for app in self.apps:
            if app.label == label:
                return app
        raise KeyError(label)

    def partitions(self) -> List[Tuple[Account, str, float]]:
        """Every (account, region) that has a CloudTrail trail, with its share of volume."""
        out = []
        total = sum(account.weight for account in self.accounts)
        for account in self.accounts:
            for region, share in account.regions:
                out.append((account, region, account.weight / total * share))
        return out


def ipv4(base: str, offset: int) -> str:
    """The address `offset` places after `base`."""
    a, b, c, d = (int(part) for part in base.split("."))
    value = ((a << 24) | (b << 16) | (c << 8) | d) + offset
    return "%d.%d.%d.%d" % (value >> 24 & 255, value >> 16 & 255, value >> 8 & 255, value & 255)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance between two points."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = (
        math.sin((p2 - p1) / 2) ** 2
        + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    )
    return 6371.0 * 2 * math.asin(math.sqrt(a))


def _browser_ua(rng: Any, browser: str, os_name: str) -> str:
    if os_name == "Mac OS X":
        platform = "Macintosh; Intel Mac OS X 10_15_7"
    elif os_name == "Windows 10":
        platform = "Windows NT 10.0; Win64; x64"
    else:
        platform = "X11; Linux x86_64"
    major = between(rng, 118, 131)
    if browser == "FIREFOX":
        version = between(rng, 115, 133)
        return "Mozilla/5.0 (%s; rv:%d.0) Gecko/20100101 Firefox/%d.0" % (
            platform,
            version,
            version,
        )
    if browser == "SAFARI":
        return (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
            "Version/%d.%d Safari/605.1.15" % (between(rng, 16, 18), between(rng, 0, 6))
        )
    chrome = "Chrome/%d.0.%d.%d" % (major, between(rng, 5990, 6780), between(rng, 40, 210))
    text = "Mozilla/5.0 (%s) AppleWebKit/537.36 (KHTML, like Gecko) %s Safari/537.36" % (
        platform,
        chrome,
    )
    if browser == "EDGE":
        text += " Edg/%d.0.%d.%d" % (major, between(rng, 2000, 2900), between(rng, 40, 99))
    return text


def _cli_ua(rng: Any, os_name: str) -> str:
    if os_name == "Mac OS X":
        system = "Darwin/%d.%d.0 exe/%s" % (
            between(rng, 22, 24),
            between(rng, 0, 6),
            pick(rng, ("x86_64", "arm64")),
        )
    elif os_name == "Windows 10":
        system = "Windows/10 exe/AMD64"
    else:
        system = "Linux/%d.%d.0-%d-generic exe/x86_64.ubuntu.22" % (
            between(rng, 5, 6),
            between(rng, 2, 15),
            between(rng, 20, 110),
        )
    return "aws-cli/2.%d.%d Python/3.11.%d %s prompt/off" % (
        between(rng, 13, 22),
        between(rng, 0, 40),
        between(rng, 4, 9),
        system,
    )


def sdk_user_agent(rng: Any, flavour: str) -> str:
    """A user agent like the AWS SDKs send, with believable version numbers."""
    kernel = "5.10.%d-%d.%d.amzn2.x86_64" % (
        between(rng, 190, 230),
        between(rng, 190, 230),
        between(rng, 800, 960),
    )
    if flavour == "go":
        return (
            "aws-sdk-go-v2/1.%d.%d os/linux lang/go#1.%d.%d md/GOOS#linux md/GOARCH#%s exec-env/%s"
            % (
                between(rng, 21, 32),
                between(rng, 0, 9),
                between(rng, 20, 23),
                between(rng, 0, 9),
                pick(rng, ("amd64", "arm64")),
                pick(rng, ("AWS_ECS_FARGATE", "AWS_ECS_EC2", "EKS")),
            )
        )
    if flavour == "python":
        minor, patch = between(rng, 28, 35), between(rng, 0, 99)
        return (
            "Boto3/1.%d.%d md/Botocore#1.%d.%d ua/2.0 os/linux#%s md/arch#x86_64 lang/python#3.%d.%d "
            "md/pyimpl#CPython cfg/retry-mode#%s Botocore/1.%d.%d"
            % (
                minor,
                patch,
                minor,
                patch,
                kernel,
                between(rng, 9, 12),
                between(rng, 0, 9),
                pick(rng, ("legacy", "standard", "adaptive")),
                minor,
                patch,
            )
        )
    if flavour == "java":
        update = between(rng, 5, 12)
        return (
            "aws-sdk-java/2.%d.%d Linux/%s OpenJDK_64-Bit_Server_VM/17.0.%d+%d Java/17.0.%d "
            "vendor/Amazon.com_Inc. io/sync http/Apache cfg/retry-mode/legacy"
            % (
                between(rng, 20, 29),
                between(rng, 0, 60),
                kernel,
                update,
                between(rng, 7, 11),
                update,
            )
        )
    if flavour == "js":
        return (
            "aws-sdk-js/3.%d.0 ua/2.1 os/linux#%s lang/js md/nodejs#%d.%d.%d exec-env/AWS_Lambda_nodejs%d.x"
            % (
                between(rng, 400, 720),
                kernel,
                pick(rng, (18, 20)),
                between(rng, 9, 19),
                between(rng, 0, 4),
                pick(rng, (18, 20)),
            )
        )
    if flavour == "node-agent":
        return "aws-sdk-go/1.%d.%d (go1.%d.%d; linux; %s) amazon-ssm-agent/3.%d.%d.0" % (
            between(rng, 44, 55),
            between(rng, 0, 300),
            between(rng, 20, 22),
            between(rng, 0, 12),
            pick(rng, ("amd64", "arm64")),
            between(rng, 1, 3),
            between(rng, 100, 2500),
        )
    if flavour == "kube":
        return "aws-sdk-go/1.%d.%d (go1.%d.%d; linux; amd64) %s/v%d.%d.%d" % (
            between(rng, 44, 55),
            between(rng, 0, 300),
            between(rng, 20, 22),
            between(rng, 0, 12),
            pick(
                rng,
                (
                    "aws-node",
                    "kubelet",
                    "cluster-autoscaler",
                    "aws-load-balancer-controller",
                    "external-dns",
                    "ebs-csi-driver",
                    "karpenter",
                ),
            ),
            1,
            between(rng, 12, 31),
            between(rng, 0, 9),
        )
    if flavour == "terraform":
        return (
            "APN/1.0 HashiCorp/1.0 Terraform/1.%d.%d (+https://www.terraform.io) "
            "terraform-provider-aws/5.%d.%d (+https://registry.terraform.io/providers/hashicorp/aws) "
            "aws-sdk-go-v2/1.%d.%d os/linux lang/go#1.21.%d md/GOOS#linux md/GOARCH#amd64"
            % (
                between(rng, 5, 9),
                between(rng, 0, 7),
                between(rng, 20, 80),
                between(rng, 0, 2),
                between(rng, 21, 32),
                between(rng, 0, 9),
                between(rng, 0, 9),
            )
        )
    if flavour == "vendor":
        return pick(
            rng,
            (
                "Datadog",
                "Wiz/Scanner",
                "Vanta",
                "Grafana/10.%d.%d" % (between(rng, 0, 4), between(rng, 0, 9)),
                "Snowflake/1.0",
                "Fivetran/1.0",
            ),
        )
    return "AWS Internal"


def _make_places(rng: Any) -> Tuple[List[Place], List[Place], List[str]]:
    places = []
    office_ip = 10
    for index, row in enumerate(OFFICES):
        city, state, country, country_name, postal, lat, lon, offset, _share = row
        place = Place(
            city,
            state,
            country,
            country_name,
            postal,
            lat,
            lon,
            offset,
            isp=ISP_NAMES[index % len(ISP_NAMES)],
            asn=64512 + index * 7,
            isp_domain="%s.example.net"
            % ISP_NAMES[index % len(ISP_NAMES)].lower().replace(" ", ""),
            office_ips=[ipv4("203.0.113.0", office_ip), ipv4("203.0.113.0", office_ip + 1)],
        )
        office_ip += 4
        places.append(place)
    attackers = []
    for index, row in enumerate(ATTACKER_PLACES):
        city, state, country, country_name, postal, lat, lon = row
        attackers.append(
            Place(
                city,
                state,
                country,
                country_name,
                postal,
                lat,
                lon,
                0.0,
                isp=HOSTING_NAMES[index % len(HOSTING_NAMES)],
                asn=64496 + index,
                isp_domain="hosting-%d.example.org" % (index + 1),
            )
        )
    vpn_ips = [ipv4("203.0.113.0", 200 + n) for n in range(6)]
    return places, attackers, vpn_ips


def _make_accounts(seed: int, rng: Any) -> List[Account]:
    accounts = []
    services_by_env = {
        "prod": len(MICROSERVICES),
        "staging": 60,
        "dev": 60,
        "data": 18,
        "shared": 14,
        "security": 6,
        "mgmt": 3,
        "sandbox": 8,
    }
    for idx, (name, account_id, env, weight, human_share, regions) in enumerate(ACCOUNTS):
        account = Account(idx, name, account_id, env, weight, human_share, regions)
        count = services_by_env[env]
        account.services = (
            list(MICROSERVICES[:count])
            if env in ("prod", "staging", "dev")
            else [pick(rng, MICROSERVICES) for _ in range(count)]
        )
        account.services = sorted(set(account.services), key=account.services.index)
        account.buckets = ["example-%s-%s" % (env, purpose) for purpose in BUCKET_PURPOSES]
        account.buckets += [
            "example-%s-%s-%s" % (env, svc, pick(rng, ("data", "uploads", "events", "archive")))
            for svc in account.services
            if rng.random() < 0.4
        ]
        account.kms_keys = [_uuid(rng) for _ in range(6 + len(account.services) // 4)]
        account.secrets = [
            "%s/%s/%s" % (env, svc, kind)
            for svc in account.services
            for kind in ("db-credentials", "api-key", "signing-key")
            if rng.random() < 0.55
        ]
        account.secrets += [
            "%s/shared/%s" % (env, kind)
            for kind in ("datadog-api-key", "slack-webhook", "pagerduty-token", "smtp-password")
        ]
        account.parameters = [
            "/%s/%s/%s" % (env, svc, key)
            for svc in account.services
            for key in ("log_level", "feature_flags", "db_host", "queue_url", "cache_ttl")
            if rng.random() < 0.5
        ]
        account.tables = [
            "%s-%s" % (svc, suffix)
            for svc in account.services
            for suffix in ("state", "idempotency", "sessions")
            if rng.random() < 0.3
        ]
        account.functions = [
            "%s-%s" % (svc, suffix)
            for svc in account.services
            for suffix in ("handler", "consumer", "cron", "authorizer")
            if rng.random() < 0.28
        ]
        account.clusters = ["%s-%s" % (env, suffix) for suffix in ("main", "batch", "edge")][
            : 1 + (weight > 10) * 2
        ]
        account.databases = [
            "%s_%s" % (prefix, svc.replace("-", "_"))
            for svc in account.services[:20]
            for prefix in ("raw", "curated")
            if rng.random() < 0.5
        ] or ["default"]
        account.trail = "example-org-trail" if env != "sandbox" else "sandbox-management-events"
        account.saml_provider = "AWSSSO_%s_DO_NOT_DELETE" % stable_hex(16, seed, "saml", account_id)
        for permission_set in PERMISSION_SETS:
            role_name = "AWSReservedSSO_%s_%s" % (
                permission_set,
                stable_hex(16, seed, "sso", account_id, permission_set),
            )
            account.sso_roles[permission_set] = (
                role_name,
                "AROA" + stable_b32(17, seed, "ssoid", account_id, permission_set),
            )
        for region_index, (region, _share) in enumerate(regions):
            base = ipv4("198.19.0.0", (idx * 8 + region_index) * 256)
            account.nat_ips[region] = [ipv4(base, 10 + n) for n in range(3)]
            account.vpc_endpoints[region] = [
                "vpce-0" + stable_hex(16, seed, "vpce", account_id, region, n) for n in range(3)
            ]
        _make_roles(seed, rng, account)
        _make_iam_users(seed, rng, account)
        accounts.append(account)
    return accounts


def _uuid(rng: Any) -> str:
    text = rand_hex(rng, 32)
    return "%s-%s-%s-%s-%s" % (text[:8], text[8:12], text[12:16], text[16:20], text[20:])


def _make_roles(seed: int, rng: Any, account: Account) -> None:
    scale = {"prod": 1.0, "staging": 0.35, "dev": 0.3}.get(account.env, 0.2)
    roles = []  # type: List[Tuple[str, str, str, str, str, int, float, str]]
    # (name, kind, mix, sdk flavour, assuming service, sessions, weight, network)
    if account.env in ("prod", "staging", "dev"):
        weights = zipf_weights(len(account.services), 0.9)
        for svc, weight in zip(account.services, weights):
            sessions = max(2, int(60 * weight * scale) + between(rng, 1, 4))
            roles.append(
                (
                    "ecs-task-%s" % svc,
                    "ecs",
                    "compute",
                    pick(rng, ("go", "java", "python", "js")),
                    "ecs-tasks.amazonaws.com",
                    sessions,
                    30 * weight,
                    pick(rng, ("nat", "nat", "vpce")),
                )
            )
            if rng.random() < 0.45:
                roles.append(
                    (
                        "%s-lambda-role" % svc,
                        "lambda",
                        "lambda",
                        pick(rng, ("python", "js")),
                        "lambda.amazonaws.com",
                        1,
                        9 * weight,
                        "nat",
                    )
                )
        for name, weight in (
            ("eks-node-group-general", 14.0),
            ("eks-node-group-spot", 9.0),
            ("karpenter-node", 6.0),
        ):
            roles.append(
                (
                    name,
                    "node",
                    "node",
                    "kube",
                    "ec2.amazonaws.com",
                    max(4, int(120 * scale)),
                    weight,
                    "nat",
                )
            )
        for name, weight in (
            ("cluster-autoscaler", 3.0),
            ("aws-load-balancer-controller", 3.0),
            ("external-dns", 1.5),
            ("ebs-csi-controller", 1.2),
            ("fluent-bit", 4.0),
            ("cert-manager", 0.4),
            ("vault-server", 1.5),
            ("argo-workflows", 1.0),
        ):
            roles.append(
                (name, "node", "controller", "kube", "eks.amazonaws.com", 2, weight, "vpce")
            )
    if account.env == "data":
        for name, mix, flavour, service, sessions, weight in (
            ("airflow-worker", "data", "python", "ec2.amazonaws.com", 24, 24.0),
            ("airflow-scheduler", "data", "python", "ec2.amazonaws.com", 2, 6.0),
            ("glue-etl-role", "data", "python", "glue.amazonaws.com", 30, 18.0),
            ("emr-ec2-role", "data", "java", "ec2.amazonaws.com", 60, 16.0),
            ("sagemaker-execution", "data", "python", "sagemaker.amazonaws.com", 12, 6.0),
            ("athena-query-runner", "data", "java", "ecs-tasks.amazonaws.com", 6, 9.0),
            ("dbt-runner", "data", "python", "ecs-tasks.amazonaws.com", 4, 7.0),
            ("kinesis-firehose-delivery", "compute", "java", "firehose.amazonaws.com", 8, 5.0),
            ("redshift-spectrum", "data", "java", "redshift.amazonaws.com", 4, 4.0),
        ):
            roles.append((name, "data", mix, flavour, service, sessions, weight, "vpce"))
    for name, mix, flavour, service, weight, network in (
        ("github-actions-deploy", "deploy", "go", "sts.amazonaws.com", 5.0, "external"),
        ("terraform-apply", "deploy", "terraform", "sts.amazonaws.com", 4.0, "external"),
        ("DatadogIntegrationRole", "monitor", "vendor", "sts.amazonaws.com", 7.0, "external"),
        ("security-audit-scanner", "monitor", "python", "sts.amazonaws.com", 3.0, "external"),
        ("config-recorder", "monitor", "internal", "config.amazonaws.com", 4.0, "aws"),
        ("backup-operator", "backup", "internal", "backup.amazonaws.com", 1.5, "aws"),
        ("cost-explorer-export", "monitor", "python", "lambda.amazonaws.com", 0.5, "nat"),
    ):
        roles.append(
            (
                name,
                "deploy" if mix == "deploy" else "monitor",
                mix,
                flavour,
                service,
                3,
                weight,
                network,
            )
        )
    for name, kind, mix, flavour, service, sessions, weight, network in roles:
        role = Role(
            name=name,
            account=account.idx,
            kind=kind,
            mix=mix,
            role_id="AROA" + stable_b32(17, seed, "role", account.id, name),
            user_agent=sdk_user_agent(rng, flavour),
            sessions=sessions,
            weight=weight,
            network=network,
            service=service,
        )
        if network == "external":
            role.ips = [
                ipv4("198.19.128.0", between(rng, 1, 16000)) for _ in range(between(rng, 2, 6))
            ]
        if kind in ("ecs", "lambda", "data") and rng.random() < 0.12:
            role.noisy = pick(
                rng,
                (
                    ("kms.amazonaws.com", "AccessDenied"),
                    ("s3.amazonaws.com", "AccessDenied"),
                    ("secretsmanager.amazonaws.com", "AccessDeniedException"),
                    ("dynamodb.amazonaws.com", "AccessDeniedException"),
                ),
            )
        account.roles.append(role)


def _make_iam_users(seed: int, rng: Any, account: Account) -> None:
    names = {
        "prod": (
            "svc-jenkins-deploy",
            "svc-datadog",
            "svc-snowflake-loader",
            "svc-backup",
            "svc-cdn-purge",
            "svc-data-export",
            "svc-grafana",
            "svc-legacy-api",
            "svc-sftp-transfer",
            "svc-ses-smtp",
        ),
        "data": (
            "svc-snowflake-loader",
            "svc-fivetran",
            "svc-tableau-extract",
            "svc-data-export",
            "svc-airbyte",
            "svc-looker",
        ),
        "staging": ("svc-jenkins-deploy", "svc-e2e-tests", "svc-loadtest", "svc-legacy-api"),
        "dev": ("svc-jenkins-deploy", "svc-localstack-sync", "svc-e2e-tests", "svc-seed-data"),
        "shared": ("svc-artifactory", "svc-dns-updater", "svc-ci-cache", "svc-packer"),
        "security": ("svc-siem-export", "svc-vuln-scanner"),
        "mgmt": ("svc-billing-export", "svc-org-inventory"),
        "sandbox": ("svc-demo",),
    }[account.env]
    mixes = {
        "svc-jenkins-deploy": "deploy",
        "svc-datadog": "monitor",
        "svc-grafana": "monitor",
        "svc-vuln-scanner": "monitor",
        "svc-org-inventory": "monitor",
        "svc-packer": "deploy",
    }
    for index, name in enumerate(names):
        keys = [
            "AKIA" + stable_b32(16, seed, "akia", account.id, name, n)
            for n in range(1 + (rng.random() < 0.3))
        ]
        flavour = pick(rng, ("python", "java", "go", "python"))
        user = IamUser(
            name=name,
            account=account.idx,
            user_id="AIDA" + stable_b32(17, seed, "aida", account.id, name),
            arn="arn:aws:iam::%s:user/%s" % (account.id, name),
            access_keys=keys,
            ips=[ipv4("198.19.192.0", between(rng, 1, 8000)) for _ in range(between(rng, 1, 3))],
            user_agent=sdk_user_agent(rng, flavour),
            mix=mixes.get(name, "storage"),
            weight=4.0 / (index + 1),
        )
        account.iam_users.append(user)


def _make_repos(rng: Any) -> List[Repo]:
    names = []
    for svc in MICROSERVICES:
        names.append((svc + "-service", pick(rng, ENG_TEAMS)))
        if rng.random() < 0.9:
            names.append(
                (
                    svc + pick(rng, ("-api", "-worker", "-client", "-web", "-infra", "-proto")),
                    pick(rng, ENG_TEAMS),
                )
            )
        if rng.random() < 0.6:
            names.append(
                (svc + pick(rng, ("-lib", "-sdk", "-tools", "-migrations")), pick(rng, ENG_TEAMS))
            )
    for name, team in (
        ("infra-terraform", "infra"),
        ("k8s-manifests", "infra"),
        ("platform-charts", "platform"),
        ("docs", "platform"),
        ("design-system", "web"),
        ("mobile-ios", "mobile"),
        ("mobile-android", "mobile"),
        ("web-app", "web"),
        ("data-pipelines", "platform"),
        ("dbt-models", "platform"),
        ("ml-models", "search"),
        ("security-tools", "infra"),
        ("runbooks", "sre"),
        ("sdk-python", "platform"),
        ("sdk-js", "web"),
        ("monorepo", "platform"),
        ("ci-templates", "infra"),
        ("dotfiles", "infra"),
        ("incident-reviews", "sre"),
        ("public-api-docs", "platform"),
        ("oss-logging-lib", "platform"),
    ):
        names.append((name, team))
    order = list(range(len(names)))
    rng.shuffle(order)
    weights = zipf_weights(len(names), 0.85)
    repos = []
    for rank, index in enumerate(order):
        name, team = names[index]
        roll = rng.random()
        visibility = (
            "public"
            if name.startswith(("public-", "oss-"))
            else ("internal" if roll < 0.18 else "private")
        )
        repos.append(
            Repo(
                idx=0,
                name=name,
                id=between(rng, 300000000, 899999999),
                visibility=visibility,
                team=team,
                weight=weights[rank],
            )
        )
    repos.sort(key=lambda repo: repo.name)
    for idx, repo in enumerate(repos):
        repo.idx = idx
    return repos


def _make_employees(
    seed: int,
    rng: Any,
    count: int,
    places: List[Place],
    accounts: List[Account],
    repos: List[Repo],
    apps: List[OktaApp],
) -> List[Employee]:
    pairs = set()
    people = []
    place_picker = Weighted([(place, row[8]) for place, row in zip(places, OFFICES)])
    dept_picker = Weighted([(row, row[1]) for row in DEPARTMENTS])
    browser_picker, os_picker = Weighted(BROWSERS), Weighted(DESKTOPS)
    home_offsets = rng.sample(range(256, 65000), count)
    app_picker = Weighted([(app.idx, app.weight) for app in apps])
    by_env = dict((account.env, account.idx) for account in accounts)
    repos_by_team = {}  # type: Dict[str, List[int]]
    for repo in repos:
        repos_by_team.setdefault(repo.team, []).append(repo.idx)
    popular = sorted(range(len(repos)), key=lambda i: -repos[i].weight)[:25]
    for idx in range(count):
        while True:
            first, last = pick(rng, FIRST_NAMES), pick(rng, LAST_NAMES)
            if (first, last) not in pairs:
                pairs.add((first, last))
                break
        department, _share, kind = dept_picker.pick(rng)
        place = place_picker.pick(rng)
        os_name = os_picker.pick(rng)
        browser = browser_picker.pick(rng)
        if browser == "SAFARI" and os_name != "Mac OS X":
            browser = "CHROME"
        if browser == "EDGE" and os_name == "Linux":
            browser = "FIREFOX"
        team = pick(rng, ENG_TEAMS) if kind == "eng" else department.lower()
        email = "%s.%s@%s" % (first, last, DOMAIN)
        person = Employee(
            idx=idx,
            first=first,
            last=last,
            email=email,
            name="%s %s" % (first.capitalize(), last.capitalize()),
            okta_id="00u" + stable_b62(17, seed, "okta-user", email),
            department=department,
            kind=kind,
            team=team,
            title=pick(rng, TITLES[kind]),
            place=place,
            lat=round(place.lat + (rng.random() - 0.5) * 0.5, 4),
            lon=round(place.lon + (rng.random() - 0.5) * 0.5, 4),
            home_ip=ipv4("198.18.0.0", home_offsets[idx]),
            mobile_ip=ipv4("100.64.0.0", between(rng, 256, 4000000)),
            office_share=pick(rng, (0.0, 0.0, 0.2, 0.4, 0.6, 0.8)),
            work_start=7.0 + rng.random() * 3.5,
            work_hours=7.5 + rng.random() * 2.5,
            activity=math.exp(rng.gauss(0.0, 0.7)),
            weekend=0.4 if rng.random() < 0.06 else 0.02 + rng.random() * 0.1,
            browser=browser,
            os=os_name,
            browser_ua=_browser_ua(rng, browser, os_name),
            cli_ua=_cli_ua(rng, os_name),
            terraform_ua=sdk_user_agent(rng, "terraform"),
            git_ua="git/2.%d.%d" % (between(rng, 39, 47), between(rng, 0, 3)),
            device_id="guo" + stable_b62(17, seed, "device", email),
            okta_admin=(kind == "it"),
        )
        # Apps: everyone has the basics, then a personal long tail.
        chosen = [0 if kind in ("eng", "data", "sec") else 2, 2, 3, 4]
        for _ in range(between(rng, 5, 16)):
            chosen.append(app_picker.pick(rng))
        if kind in ("eng", "data"):
            chosen.append(1)
        person.apps = sorted(set(chosen))
        if kind in ("eng", "data", "sec"):
            _grant_aws(rng, person, by_env)
        if kind in ("eng", "data") or (kind == "sec" and rng.random() < 0.5):
            person.github_login = (
                "%s%s-ex" % (first[0], last) if rng.random() < 0.5 else ("%s-%s" % (first, last))
            )
            person.github_id = 40000000 + stable_seed_small(seed, email, 90000000)
            person.github_token_id = 1000000000 + stable_seed_small(seed, "pat" + email, 900000000)
            digest = hashlib.sha256(("%d/pat/%s" % (seed, email)).encode("utf-8")).digest()
            person.github_hashed_token = base64.b64encode(digest).decode("ascii")
            own = list(repos_by_team.get(team, []))
            rng.shuffle(own)
            mine = own[: between(rng, 3, 9)] + [
                pick(rng, popular) for _ in range(between(rng, 1, 4))
            ]
            person.repos = sorted(set(mine))
        people.append(person)
    logins = set()
    for person in people:  # GitHub logins must be unique
        if person.github_login:
            while person.github_login in logins:
                person.github_login += "2"
            logins.add(person.github_login)
    return people


def stable_seed_small(seed: int, text: str, modulo: int) -> int:
    """A stable number below `modulo` for an entity."""
    return int(stable_hex(12, seed, text), 16) % modulo


def _grant_aws(rng: Any, person: Employee, by_env: Dict[str, int]) -> None:
    grants = []  # type: List[Tuple[int, str]]
    if person.kind == "eng":
        grants.append(
            (by_env["dev"], pick(rng, ("PowerUserAccess", "DeveloperAccess", "DeveloperAccess")))
        )
        if rng.random() < 0.7:
            grants.append((by_env["staging"], pick(rng, ("DeveloperAccess", "ReadOnlyAccess"))))
        if rng.random() < 0.5:
            grants.append((by_env["prod"], "ReadOnlyAccess"))
        if person.team in ("infra", "sre", "platform"):
            grants.append((by_env["prod"], pick(rng, ("AdministratorAccess", "PowerUserAccess"))))
            grants.append((by_env["shared"], "AdministratorAccess"))
            if rng.random() < 0.4:
                grants.append((by_env["mgmt"], pick(rng, ("AdministratorAccess", "BillingAccess"))))
        if rng.random() < 0.3:
            grants.append((by_env["sandbox"], "AdministratorAccess"))
    elif person.kind == "data":
        grants.append((by_env["data"], pick(rng, ("DataScientist", "PowerUserAccess"))))
        if rng.random() < 0.5:
            grants.append((by_env["prod"], "ReadOnlyAccess"))
        if rng.random() < 0.3:
            grants.append((by_env["sandbox"], "AdministratorAccess"))
    else:
        grants.append((by_env["security"], pick(rng, ("AdministratorAccess", "SecurityAudit"))))
        grants.append((by_env["prod"], "SecurityAudit"))
        grants.append((by_env["mgmt"], "SecurityAudit"))
    seen = set()
    for account_idx, permission_set in grants:
        if account_idx not in seen:
            seen.add(account_idx)
            person.aws.append((account_idx, permission_set))


def build_world(seed: int, employees: int = 400) -> World:
    """Build the whole company from `seed`. The same arguments always give the same world."""
    rng = make_rng(seed, "world")
    places, attacker_places, vpn_ips = _make_places(rng)
    accounts = _make_accounts(seed, rng)
    repos = _make_repos(rng)
    app_weights = zipf_weights(len(OKTA_APPS), 0.8)
    apps = [
        OktaApp(
            idx,
            label,
            "0oa" + stable_b62(17, seed, "app", label),
            "SAML_2_0" if idx % 3 else "OPENID_CONNECT",
            app_weights[idx],
        )
        for idx, label in enumerate(OKTA_APPS)
    ]
    groups = [(name, "00g" + stable_b62(17, seed, "group", name)) for name in OKTA_GROUPS]
    people = _make_employees(seed, rng, max(20, int(employees)), places, accounts, repos, apps)
    ci_ips = [ipv4("100.96.0.0", between(rng, 1, 2000000)) for _ in range(1500)]
    bots = [
        ("dependabot[bot]", 49699333),
        ("github-actions[bot]", 41898282),
        ("renovate[bot]", 29139614),
        ("example-ci-bot", 40000000 + stable_seed_small(seed, "ci-bot", 90000000)),
        ("example-release-bot", 40000000 + stable_seed_small(seed, "release-bot", 90000000)),
    ]
    return World(
        seed=seed,
        places=places,
        attacker_places=attacker_places,
        employees=people,
        accounts=accounts,
        repos=repos,
        apps=apps,
        groups=groups,
        bots=bots,
        vpn_ips=vpn_ips,
        ci_ips=ci_ips,
        github_org_id=9000000 + stable_seed_small(seed, "org", 900000),
        github_business_id=10000 + stable_seed_small(seed, "business", 80000),
        identity_store="d-" + stable_hex(10, seed, "identity-store"),
    )


def world_summary(world: World) -> Dict[str, Any]:
    """A JSON-ready listing of the entities, written next to the data as `world.json`."""
    return {
        "company": COMPANY,
        "domain": DOMAIN,
        "github_org": GITHUB_ORG,
        "seed": world.seed,
        "accounts": [
            {
                "name": a.name,
                "id": a.id,
                "environment": a.env,
                "regions": [r for r, _ in a.regions],
                "trail": a.trail,
                "iam_users": [
                    {
                        "name": u.name,
                        "arn": u.arn,
                        "access_key_ids": u.access_keys,
                        "usual_ips": u.ips,
                    }
                    for u in a.iam_users
                ],
                "role_count": len(a.roles),
                "bucket_count": len(a.buckets),
            }
            for a in world.accounts
        ],
        "employees": [
            {
                "email": e.email,
                "name": e.name,
                "okta_id": e.okta_id,
                "department": e.department,
                "team": e.team,
                "title": e.title,
                "city": e.place.city,
                "country": e.place.country,
                "usual_ips": e.usual_ips(),
                "github_login": e.github_login or None,
                "okta_admin": e.okta_admin,
                "aws": [
                    {
                        "account": world.accounts[a].name,
                        "account_id": world.accounts[a].id,
                        "permission_set": p,
                    }
                    for a, p in e.aws
                ],
            }
            for e in world.employees
        ],
        "repositories": [
            {"name": r.full_name, "visibility": r.visibility, "team": r.team} for r in world.repos
        ],
        "okta_apps": [{"label": a.label, "id": a.id} for a in world.apps],
        "offices": [
            {"city": p.city, "country": p.country, "egress_ips": p.office_ips} for p in world.places
        ],
        "vpn_ips": world.vpn_ips,
    }
