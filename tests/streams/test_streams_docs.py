"""The storage and stream pages under `docs/site/ingestion/`: their examples are real.

Every `python` block is executed with the network cut off at the lowest level (the urllib
openers and `socket.create_connection`). A block passes when it runs to its end or when
it gets as far as the first network call; any other error means the page shows code that
does not match the library. Every `json` block must parse. Every page must carry the
status line and say what was not tested.
"""

import json
import os
import re
import socket

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SITE = os.path.join(ROOT, "docs", "site", "ingestion")
PAGES = {
    "storage": ["index.md", "amazon-s3.md", "s3-compatible.md", "google-cloud-storage.md",
                "azure-blob-storage.md"],
    "streams": ["index.md", "kafka.md", "amazon-kinesis.md", "amazon-msk.md",
                "confluent-cloud.md", "redpanda.md", "cribl.md"],
}
ALL = [os.path.join(folder, name) for folder in sorted(PAGES) for name in PAGES[folder]]
_FENCE = re.compile(r"^```([a-z]*)\n(.*?)^```\s*$", re.MULTILINE | re.DOTALL)
# Pages whose examples must get as far as a network call, and how many of them.
REACH_THE_NETWORK = {
    "storage/index.md": 1, "storage/amazon-s3.md": 2, "storage/s3-compatible.md": 1,
    "storage/google-cloud-storage.md": 1, "storage/azure-blob-storage.md": 1,
    "streams/index.md": 1, "streams/kafka.md": 1, "streams/amazon-kinesis.md": 1,
    "streams/amazon-msk.md": 1, "streams/confluent-cloud.md": 1, "streams/redpanda.md": 1,
}


class Offline(BaseException):
    """Raised instead of opening a connection. Not an Exception, so no retry loop eats it."""


def page(name):
    with open(os.path.join(SITE, name), encoding="utf-8") as handle:
        return handle.read()


def blocks(name, language):
    return [body for tag, body in _FENCE.findall(page(name)) if tag == language]


@pytest.fixture
def offline(monkeypatch, tmp_path):
    from trailgrep.aws import http

    class NoOpener(object):
        def open(self, request, timeout=None):
            raise Offline(request.full_url)

    def no_connection(address, *args, **kwargs):
        raise Offline("%s:%s" % (address[0], address[1]))

    monkeypatch.setattr(http, "_OPENER", NoOpener())
    monkeypatch.setattr(http, "_DIRECT_OPENER", NoOpener())
    monkeypatch.setattr(socket, "create_connection", no_connection)
    for name in list(os.environ):
        if name.startswith(("AWS_", "TRAILGREP_")):
            monkeypatch.delenv(name)
    for name, value in {
        "HOME": str(tmp_path),
        "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
        "AWS_SECRET_ACCESS_KEY": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "TRAILGREP_GCS_HMAC_ACCESS_ID": "GOOGEXAMPLEACCESSID",
        "TRAILGREP_GCS_HMAC_SECRET": "example-hmac-secret",
        "TRAILGREP_AZURE_STORAGE_ACCOUNT": "examplelogs",
        "TRAILGREP_AZURE_SAS_TOKEN": "sv=2021-08-06&sr=c&sp=rl&sig=example",
        "KAFKA_PASSWORD": "example-password",
        "REDPANDA_PASSWORD": "example-password",
        "CONFLUENT_API_KEY": "EXAMPLEKEY",
        "CONFLUENT_API_SECRET": "example-secret",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(tmp_path)


def test_every_page_exists_and_no_other_page_is_in_the_two_folders():
    for folder, names in PAGES.items():
        found = sorted(n for n in os.listdir(os.path.join(SITE, folder)) if n.endswith(".md"))
        assert found == sorted(names)


@pytest.mark.parametrize("name", ALL)
def test_page_has_the_status_line_and_a_limits_section(name):
    text = " ".join(page(name).split()).replace("> ", "")
    assert "Status on 24 December 2026" in text
    assert "tested against recorded or constructed bytes, not against" in text
    assert "\n## Limits\n" in page(name)
    assert "Not tested" in page(name).split("\n## Limits\n", 1)[1]


@pytest.mark.parametrize("name", ALL)
def test_json_examples_parse(name):
    for body in blocks(name, "json"):
        assert isinstance(json.loads(body), dict)


@pytest.mark.parametrize("name", ALL)
def test_python_examples_run_until_they_need_the_network(name, offline, capsys):
    reached = 0
    for body in blocks(name, "python"):
        try:
            exec(compile(body, name, "exec"), {"__name__": "__docs__"})
        except Offline:
            reached += 1
    assert reached == REACH_THE_NETWORK.get(name, 0)


def test_only_known_languages_are_used_and_no_code_sits_inside_a_list():
    for name in ALL:
        text = page(name)
        tags = set(re.findall(r"^```([A-Za-z0-9_+-]+)\s*$", text, re.MULTILINE))
        assert tags <= {"python", "json", "bash", "text"}, (name, tags)
        assert not re.search(r"^[ \t]+```", text, re.MULTILINE), name
        assert text.count("```") % 2 == 0, name


def test_the_limits_the_brief_names_are_stated_plainly():
    kafka = page("streams/kafka.md")
    assert "No consumer groups" in kafka and "Gzip and uncompressed batches only" in kafka
    assert "not de-aggregated" in page("streams/amazon-kinesis.md")
    assert "service-account JSON key file is not built" in " ".join(
        page("storage/google-cloud-storage.md").split()).replace("> ", "")
    assert "Microsoft Entra ID sign-in is not built" in page("storage/azure-blob-storage.md")
    cribl = page("streams/cribl.md")
    assert "/v1/collect/http/{receiver_id}" in cribl and "## Send to S3" in cribl
    s3 = page("storage/amazon-s3.md")
    assert '"s3:GetObject"' in s3 and '"QueueConfigurations"' in s3
