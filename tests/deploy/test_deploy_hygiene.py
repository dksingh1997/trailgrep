"""Checks that hold for every file in the deployment area, whatever its type.

- No file contains an account id, access key, API key or private key that looks real.
- Every `TRAILGREP_*` variable named anywhere is defined in the specs.
- Every README and every documentation page says, with the date, that the files were
  validated structurally and not applied.
- No file asks for elevated privileges or opens the service to the whole internet.
"""

import os
import re
from typing import Iterator, List, Tuple

import pytest

import deploy_testlib as lib

TESTS = os.path.join(lib.ROOT, "tests", "deploy")
AREAS = (lib.DEPLOY, lib.DOCS, TESTS)

# Account ids that AWS's own documentation uses in its examples. `123456789012` is the
# one the demo data's production account has (`trailgrep.demo.world.ACCOUNT_PROD`).
FAKE_ACCOUNTS = {"111122223333", "444455556666", "123456789012"}
EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net")

ACCOUNT_ID = re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")
ACCESS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ABIA|ACCA)[A-Z0-9]{16}\b")
API_KEY = re.compile(r"\btgk_[0-9a-f]{32}\b")
PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
VENDOR_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|xox[abprs]-[A-Za-z0-9-]{10,}|"
                          r"sk_live_[A-Za-z0-9]{16,}|SSWS [A-Za-z0-9_-]{30,})")
SECRET_ASSIGNMENT = re.compile(
    r"(?im)^[ \t#]*(?:export[ \t]+)?"
    r"(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|TRAILGREP_SECRET_KEY|TRAILGREP_ADMIN_API_KEY|"
    r"TRAILGREP_METRICS_TOKEN|MINIO_ROOT_PASSWORD)[ \t]*[:=][ \t]*(\S.*)$")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
# A value that is a reference, a command or a placeholder, not a literal secret.
NOT_LITERAL = re.compile(r"[$<{(]|^\"?\$|required|none|unset|empty|\.\.\.")


def area_files() -> List[str]:
    found = []  # type: List[str]
    for area in AREAS:
        for path in lib.walk(area):
            if path.endswith((".pyc", ".png", ".jpg", ".gz", ".tgz", ".zip")):
                continue
            found.append(path)
    return sorted(found)


FILES = area_files()
IDS = [lib.rel(path) for path in FILES]


def problems(text: str) -> Iterator[Tuple[int, str]]:
    """Yield `(line number, what looks real)` for one file's text."""
    for number, line in enumerate(text.split("\n"), 1):
        for match in ACCOUNT_ID.finditer(line):
            if match.group(0) not in FAKE_ACCOUNTS:
                yield number, "12-digit number %s is not a documentation account id" % match.group(0)
        for match in ACCESS_KEY_ID.finditer(line):
            if not match.group(0).endswith("EXAMPLE"):
                yield number, "access key id that does not end in EXAMPLE"
        if API_KEY.search(line):
            yield number, "literal API key"
        if PRIVATE_KEY.search(line):
            yield number, "private key block"
        if VENDOR_TOKEN.search(line):
            yield number, "vendor token"
        for match in EMAIL.finditer(line):
            domain = match.group(1).lower()
            if not domain.endswith(EXAMPLE_DOMAINS):
                yield number, "email address at %s" % domain
    for match in SECRET_ASSIGNMENT.finditer(text):
        value = match.group(2).strip().strip("\"'")
        if value and not NOT_LITERAL.search(value) and len(value) >= 8:
            line = text.count("\n", 0, match.start()) + 1
            yield line, "%s is set to a literal value" % match.group(1)


def test_there_are_files_to_check():
    assert len(FILES) > 60
    assert any(path.endswith("install.sh") for path in FILES)
    assert any(path.endswith("aws-manual-cli.md") for path in FILES)


@pytest.mark.parametrize("path", FILES, ids=IDS)
def test_no_real_looking_account_ids_or_keys(path):
    found = ["%s:%d: %s" % (lib.rel(path), line, what) for line, what in problems(lib.read(path))]
    assert not found, "\n".join(found)


def _fake(prefix: str, body: str) -> str:
    # Built at run time so that this file itself holds nothing that looks like a key.
    return prefix + body


@pytest.mark.parametrize("text, expected", [
    ("arn:aws:iam::" + "9" * 12 + ":role/x", "12-digit number"),
    (_fake("AKIA", "ABCDEFGHIJKLMNOP"), "access key id"),
    (_fake("tgk_", "0123456789abcdef" * 2), "literal API key"),
    (_fake("-----BEGIN RSA ", "PRIVATE KEY-----"), "private key block"),
    (_fake("ghp_", "a" * 36), "vendor token"),
    ("contact: someone@" + "corp.internal", "email address"),
    (_fake("AWS_SECRET_ACCESS_KEY=", "wJalrXUtnFEMIK7MDENGbPxRfiCY"), "literal value"),
    (_fake("TRAILGREP_SECRET_KEY: ", "0f" * 32), "literal value"),
    (_fake("TRAILGREP_METRICS_TOKEN=", "3c" * 16), "literal value"),
])
def test_the_checks_catch_what_they_should(text, expected):
    found = [what for _, what in problems(text)]
    assert any(expected in what for what in found), found


@pytest.mark.parametrize("text", [
    "arn:aws:iam::111122223333:role/trailgrep-service",
    "arn:aws:iam::444455556666:role/trailgrep-log-access",
    "accessKeyId: AKIAIOSFODNN7EXAMPLE",
    "TRAILGREP_SECRET_KEY=",
    "TRAILGREP_SECRET_KEY: ${TRAILGREP_SECRET_KEY:?set it}",
    "# TRAILGREP_METRICS_TOKEN=",
    "export TRAILGREP_METRICS_TOKEN=\"$(openssl rand -hex 24)\"",
    "export TRAILGREP_ADMIN_API_KEY=\"tgk_$(openssl rand -hex 16)\"",
    "| `TRAILGREP_SECRET_KEY` | none, required | Encrypts sink secrets at rest |",
    "alice@example.com",
    "8ffce7d904fb270aed3d0b2dc0003ec34329d5ba51d048a9d73e1d10109a8aaa  quickwit.tar.gz",
    "111122223333_CloudTrail_us-east-1_20261223T1005Z_example.json.gz",
])
def test_the_checks_accept_documentation_values(text):
    assert list(problems(text)) == []


# ------------------------------------------------------------- spec variables

@pytest.mark.parametrize("path", [p for p in FILES if not p.startswith(TESTS)],
                         ids=[i for p, i in zip(FILES, IDS) if not p.startswith(TESTS)])
def test_only_spec_variables_are_named(path):
    """Every TRAILGREP_* name in deploy/ and the docs pages is one the product reads.

    That is a variable of api.md or cli.md, or a setting of the server
    (`trailgrep.server.config.SETTINGS`), such as TRAILGREP_TLS_CERT or TRAILGREP_RATE_LIMIT.
    """
    unknown = lib.used_variables(lib.read(path)) - lib.known_variables()
    assert not unknown, "%s names variables neither the specs nor the server define: %s" % (
        lib.rel(path), sorted(unknown))


def test_engine_variables_are_read_where_the_list_says():
    for name, module in lib.ENGINE_VARIABLES.items():
        assert name in lib.read(os.path.join(lib.ROOT, "src", module)), \
            "%s is not read by %s" % (name, module)
        assert name not in lib.server_variables(), "%s is a setting of the server" % name


def test_server_variables_cover_the_spec_settings_and_the_platform_ones():
    server = lib.server_variables()
    assert lib.spec_variables() - {"TRAILGREP_API_URL", "TRAILGREP_API_KEY"} <= server
    assert {"TRAILGREP_TLS_CERT", "TRAILGREP_TLS_KEY", "TRAILGREP_RATE_LIMIT", "TRAILGREP_METRICS_TOKEN",
            "TRAILGREP_PUBLIC_URL", "TRAILGREP_TRUST_PROXY", "TRAILGREP_CONFIG"} <= server
    assert all(re.match(r"^TRAILGREP_[A-Z][A-Z0-9_]*$", name) for name in server)


def test_spec_variables_are_the_expected_nine():
    assert lib.spec_variables() == {
        "TRAILGREP_DATA_DIR", "TRAILGREP_ENGINE", "TRAILGREP_ENGINE_URL", "TRAILGREP_LISTEN",
        "TRAILGREP_SECRET_KEY", "TRAILGREP_ADMIN_API_KEY", "TRAILGREP_OBJSTORE_URL",
        "TRAILGREP_API_URL", "TRAILGREP_API_KEY"}


def test_the_secrets_the_code_reads_are_the_three_the_server_declares():
    """The specs name two secrets. The store reads a third, `TRAILGREP_SECRET_KEY_OLD`, for
    the earlier keys while the secret key is rotated. It must be a declared secret (so
    the loader refuses it in the settings file), reach a container, and be explained
    where an operator looks: both environment examples and the configuration page."""
    from trailgrep.server import config
    declared = set("TRAILGREP_" + name.upper() for name in config._SECRET_NAMES)
    assert declared == {"TRAILGREP_SECRET_KEY", "TRAILGREP_SECRET_KEY_OLD", "TRAILGREP_ADMIN_API_KEY"}
    assert declared <= lib.server_variables()
    store = lib.read(os.path.join(lib.ROOT, "src", "trailgrep", "store", "store.py"))
    read_by_the_store = set(re.findall(r"TRAILGREP_SECRET_KEY[A-Z_]*", store))
    assert read_by_the_store == {"TRAILGREP_SECRET_KEY", "TRAILGREP_SECRET_KEY_OLD"}
    for path in (os.path.join(lib.DEPLOY, "docker", "env.example"),
                 os.path.join(lib.DEPLOY, "systemd", "trailgrep.env.example")):
        assert re.search(r"^# TRAILGREP_SECRET_KEY_OLD=$", lib.read(path), re.MULTILINE), path
    compose = lib.read(os.path.join(lib.DEPLOY, "docker", "docker-compose.yml"))
    assert re.search(r"^\s+TRAILGREP_SECRET_KEY_OLD:\s*$", compose, re.MULTILINE)
    page = lib.read(os.path.join(lib.ROOT, "docs", "site", "operations",
                                 "configuration.md"))
    assert "`TRAILGREP_SECRET_KEY_OLD`" in page and "separated by commas" in page


def test_the_first_run_setting_is_declared_and_carries_its_warning():
    """`TRAILGREP_SETUP_FROM_ANYWHERE` is read by the first-run rules. It is a declared
    setting, and the page that documents it says what it gives away."""
    assert "TRAILGREP_SETUP_FROM_ANYWHERE" in lib.server_variables()
    firstrun = lib.read(os.path.join(lib.ROOT, "src", "trailgrep", "auth", "firstrun.py"))
    assert 'ANYWHERE_ENV = "TRAILGREP_SETUP_FROM_ANYWHERE"' in firstrun
    page = lib.read(os.path.join(lib.ROOT, "docs", "site", "operations",
                                 "configuration.md"))
    warning = page.split("> **Warning** `TRAILGREP_SETUP_FROM_ANYWHERE=true`", 1)
    assert len(warning) == 2, "the configuration page has no warning for the setting"
    assert "anyone" in warning[1][:200] and "first administrator" in warning[1][:200]


# ------------------------------------------------------------------- honesty

READMES = [path for path in FILES if os.path.basename(path) == "README.md"]
PAGES = [path for path in FILES if path.startswith(lib.DOCS) and path.endswith(".md")]
STATUS_DATE = "24 December 2026"
STRUCTURAL = re.compile(r"validated\s+structurally|checked\s+structurally")
NOT_DONE = re.compile(
    r"(?:not|never)\s+(?:been\s+)?(?:applied|run|deployed|installed|built|started|executed|"
    r"rehearsed|performed|reproduced|downloaded)|not\s+possible|"
    r"\bno\s+(?:\w+\s+){1,5}was\s+(?:run|created|started|built|performed)|"
    r"nothing\s+on\s+this\s+page\s+is\s+a\s+measured", re.IGNORECASE)


def _status_text(path: str) -> str:
    """The text of the paragraphs and block quotes that carry the status date."""
    blocks = re.split(r"\n[ \t>]*\n", lib.read(path))
    chosen = "\n".join(block for block in blocks if STATUS_DATE in block)
    # Join the lines of a block quote, so that a phrase may wrap.
    return re.sub(r"\s*\n(?:> ?)?\s*", " ", chosen).strip()


def test_every_deploy_folder_has_a_readme():
    folders = ["docker", "local", "terraform/aws", "terraform/aws-log-source", "cloudformation",
               "helm/trailgrep", "systemd"]
    for folder in folders:
        assert os.path.join(lib.DEPLOY, folder, "README.md") in READMES, folder


@pytest.mark.parametrize("path", READMES, ids=[lib.rel(p) for p in READMES])
def test_readme_says_validated_structurally_not_applied(path):
    status = _status_text(path)
    assert status, "%s has no status note dated %s" % (lib.rel(path), STATUS_DATE)
    assert STRUCTURAL.search(status), "%s: say that the files were validated structurally" % lib.rel(path)
    assert NOT_DONE.search(status), "%s: say what was not applied or run" % lib.rel(path)


@pytest.mark.parametrize("path", PAGES, ids=[lib.rel(p) for p in PAGES])
def test_page_says_what_was_and_was_not_checked(path):
    status = _status_text(path)
    assert status, "%s has no status note dated %s" % (lib.rel(path), STATUS_DATE)
    assert NOT_DONE.search(status), "%s: say what was not run or applied" % lib.rel(path)
    assert "**Note** Status on %s" % STATUS_DATE in status


TEMPLATE_PAGES = ["index.md", "docker.md", "aws-setup.md", "aws-cloudformation.md",
                  "aws-terraform.md", "local-quick-start.md"]


@pytest.mark.parametrize("name", TEMPLATE_PAGES)
def test_pages_about_templates_say_validated_structurally(name):
    status = _status_text(os.path.join(lib.DOCS, name))
    assert STRUCTURAL.search(status), name
    assert re.search(r"not\s+applied|not\s+run|never\s+downloaded", status), name


# ------------------------------------------------------------------- safety

@pytest.mark.parametrize("path", [p for p in FILES if p.startswith(lib.DEPLOY)],
                         ids=[lib.rel(p) for p in FILES if p.startswith(lib.DEPLOY)])
def test_deploy_files_never_ask_for_elevated_privileges(path):
    text = lib.read(path)
    assert not re.search(r"(?m)^\s*sudo\s", text), lib.rel(path)
    assert "chmod 777" not in text and "chmod -R 777" not in text, lib.rel(path)


def test_no_example_opens_the_service_to_the_internet():
    """0.0.0.0/0 may be named only where a file says it is rejected or refused."""
    for path in FILES:
        if path.startswith(TESTS):
            continue
        for number, line in enumerate(lib.read(path).split("\n"), 1):
            if "0.0.0.0/0" not in line:
                continue
            window = " ".join(lib.read(path).split("\n")[max(0, number - 4):number + 3]).lower()
            assert re.search(r"reject|refus|never|must not|egress|outbound|not allowed|\(\?!", window), (
                "%s:%d names 0.0.0.0/0 without saying it is refused" % (lib.rel(path), number))
