"""The administration pages in docs/site/admin/ agree with the code and follow the docs rules."""

import json
import os
import re

import pytest

from trailgrep.auth import config, permissions
from trailgrep.query import parse
from trailgrep.store import Store

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ADMIN = os.path.join(ROOT, "docs", "site", "admin")
PAGES = ["index.md", "authentication.md", "sso.md", "scim.md", "roles-and-permissions.md",
         "api-keys.md", "secrets.md", "audit.md", "mfa.md", "service-accounts.md"]
FENCE_TAGS = {"query", "yaml", "bash", "json", "python", "text"}


def read(page):
    with open(os.path.join(ADMIN, page), encoding="utf-8") as handle:
        return handle.read()


def blocks(text, tag=None):
    """(tag, content) of every fenced code block, optionally only those with one tag."""
    found = re.findall(r"^```([^\n]*)\n(.*?)^```[ \t]*$", text, re.M | re.S)
    return [(lang.strip(), body) for lang, body in found if tag is None or lang.strip() == tag]


def prose(text):
    """The page without code blocks and inline code."""
    text = re.sub(r"^```.*?^```[ \t]*$", "", text, flags=re.M | re.S)
    return re.sub(r"`[^`\n]*`", "", text)


def test_all_pages_exist():
    # other areas keep pages in this directory too; these are the ones checked here
    assert set(PAGES) <= set(name for name in os.listdir(ADMIN) if name.endswith(".md"))


@pytest.mark.parametrize("page", PAGES)
def test_front_matter(page):
    text = read(page)
    match = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert match, "%s has no front matter" % page
    fields = dict(line.split(":", 1) for line in match.group(1).split("\n"))
    assert set(fields) == {"title", "description", "order"}
    assert fields["title"].strip() and len(fields["description"].strip()) > 40
    assert float(fields["order"]) >= 1                        # 6.5 sits between 6 and 7
    assert text[match.end():].lstrip().startswith("# ")       # one top heading follows


def test_page_orders_are_distinct():
    orders = [float(re.search(r"^order: ([\d.]+)$", read(page), re.M).group(1))
              for page in PAGES]
    assert len(set(orders)) == len(orders) and orders[PAGES.index("index.md")] == min(orders)


@pytest.mark.parametrize("page", PAGES)
def test_only_the_supported_markdown_is_used(page):
    text = read(page)
    for tag, _ in blocks(text):
        assert tag in FENCE_TAGS, "%s: code fence tag %r" % (page, tag)
    assert text.count("```") % 2 == 0
    plain = prose(text)
    assert not re.search(r"<[A-Za-z/!][^>]*>", plain), "%s has raw HTML" % page
    assert "![" not in plain, "%s has an image" % page
    assert not re.search(r"^#{5,}\s", plain, re.M), "%s has a heading below ####" % page
    assert not re.search(r"^ {4,}[-*] ", plain, re.M), "%s nests lists too deep" % page
    assert not re.search(r"^\s*[*+] ", plain, re.M), "%s uses * or + bullets" % page
    for quote in re.findall(r"(?:^> .*\n?)+", plain, re.M):
        assert quote.startswith("> **Note**") or quote.startswith("> **Warning**"), quote[:60]
    for target in re.findall(r"\]\(([^)]+)\)", plain):
        assert target.split("#")[0].endswith(".md"), "%s links to %s" % (page, target)
        assert os.path.exists(os.path.normpath(os.path.join(ADMIN, target.split("#")[0])))


@pytest.mark.parametrize("page", PAGES)
def test_every_query_block_is_valid_in_the_query_language(page):
    for _, body in blocks(read(page), "query"):
        text = body.strip()
        assert text and "\n" not in text, "one query per block: %r" % text
        parse(text)                                            # raises QueryError when invalid


def test_there_are_query_examples_to_check():
    assert len(blocks(read("roles-and-permissions.md"), "query")) >= 5
    assert len(blocks(read("audit.md"), "query")) >= 5


def test_restriction_filter_examples_are_accepted_as_restriction_filters():
    for _, body in blocks(read("roles-and-permissions.md"), "query"):
        assert permissions.filter_problem(body.strip()) is None, body
        assert permissions.role_problem({"name": "example",
                                         "restriction_filter": body.strip()}) is None


@pytest.mark.parametrize("page", PAGES)
def test_json_and_python_blocks_are_well_formed(page):
    text = read(page)
    for _, body in blocks(text, "json"):
        json.loads(body)
    for _, body in blocks(text, "python"):
        compile(body, page, "exec")


def test_permission_catalogue_table_is_the_generated_one():
    text = read("roles-and-permissions.md")
    assert permissions.catalogue_markdown() in text
    for item in permissions.CATALOGUE:                           # and nothing is missing
        assert "| `%s` |" % item.name in text
    rows = re.findall(r"^\| `([a-z_]+:[a-z_]+)` \|", text, re.M)
    assert sorted(set(rows)) == sorted(permissions.PERMISSIONS)


def test_builtin_roles_table_is_the_generated_one():
    text = read("roles-and-permissions.md")
    assert permissions.builtin_roles_markdown() in text
    for name in permissions.BUILTIN_ROLES:
        assert "| `%s` |" % name in text


def test_settings_table_is_the_generated_one():
    assert config.settings_markdown() in read("authentication.md")


def test_role_example_on_the_page_is_a_valid_role(tmp_path):
    text = read("roles-and-permissions.md")
    match = re.search(r'store\.create\("roles", (\{.*?\}), actor=principal\)', text, re.S)
    body = eval(match.group(1), {"__builtins__": {}})            # a dict literal from the page
    store = Store(str(tmp_path / "trailgrep.db"), env={})
    try:
        record = store.create("roles", body)
        assert record.id == "emea-analyst"
        for example in re.findall(r'^\{"indexes": .*\}$', text, re.M):
            store.create("roles", dict(json.loads(example), name="patterns"))
    finally:
        store.close()


def test_sso_connection_examples_are_valid_connections(tmp_path):
    examples = [json.loads(body) for _, body in blocks(read("sso.md"), "json")
                if '"issuer"' in body]
    assert {example["name"] for example in examples} == {"okta", "entra", "google"}
    store = Store(str(tmp_path / "trailgrep.db"), env={})
    try:
        for number, example in enumerate(examples):
            example["name"] = "%s-%d" % (example["name"], number)
            record = store.create("sso_connections", example)
            assert record.body["client_secret"]["source"] == "env"
    finally:
        store.close()


def test_sso_page_says_saml_is_out_and_points_to_oidc():
    text = read("sso.md")
    assert "SAML is not supported" in text
    for provider in ("Okta", "Entra ID", "Google"):
        assert "## Set up %s" % provider in text
    assert "OpenID Connect" in text and "No real identity provider was contacted" in text


def test_secrets_page_is_plain_about_the_encryption():
    text = " ".join(read("secrets.md").split())
    assert "built from the Python standard library only" in text
    assert "This is the recommended way in production" in text
    assert "has not been audited" in text
    assert "TRAILGREP_SECRET_KEY" in text and "env:" in text and "file:" in text


def test_pages_say_what_was_not_tested_against_real_services():
    assert "No real identity provider was contacted" in read("index.md")
    assert "No identity provider was connected" in read("scim.md")
    assert "not tested through a browser" in " ".join(read("authentication.md").split())


@pytest.mark.parametrize("page", PAGES)
def test_product_name_and_spelling(page):
    plain = prose(read(page))
    assert not re.search(r"\btrailgrep\b", re.sub(r"\]\([^)]*\)", "", plain)), \
        "%s: write Trailgrep with a capital in prose" % page
    for british in ("authorise", "organisation", "behaviour", "colour", "licence", "recognise",
                    "normalise", "honour", "favour", "centre", "catalogue", "whilst",
                    "afterwards", "towards"):
        assert british not in plain.lower(), "%s uses %r" % (page, british)


def test_two_step_page_embeds_the_generated_settings_and_is_plain_about_its_limits():
    text = read("mfa.md")
    assert config.sign_in_security_markdown() in text
    assert "TRAILGREP_SECRET_KEY" in text and "mfa_unavailable" in text
    flat = " ".join(text.split())
    assert "SAML is not offered" in flat
    assert "not tested through a browser" in flat
    for route in ("/v1/auth/mfa/enroll", "/v1/auth/mfa/enroll/confirm", "/v1/auth/mfa/verify",
                  "/v1/auth/mfa/setup", "/v1/auth/mfa/setup/confirm", "/v1/auth/mfa/disable",
                  "/v1/auth/mfa/recovery-codes", "/v1/auth/password",
                  "/v1/auth/sessions/revoke-others", "/v1/users/{id}/sessions",
                  "/mfa/reset"):
        assert route in text, route
    assert '"code": "weak_password"' in text and "mfa_enrollment_required" in text
