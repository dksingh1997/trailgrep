"""The packs printed in docs/site/compliance/packs.md are packs the loader accepts.

Each ```yaml block on that page that holds `controls` is written to a folder beside the
shipped `_evidence.yaml` and read with the real loader, the way a pack file is.
"""

import io
import os
import re

import yaml

from trailgrep.compliance import packs

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PAGE = os.path.join(ROOT, "docs", "site", "compliance", "packs.md")
SHARED = os.path.join(ROOT, "rules", "compliance", "_evidence.yaml")
_BLOCK = re.compile(r"^```yaml\n(.*?)^```$", re.M | re.S)


def printed_packs():
    with io.open(PAGE, encoding="utf-8") as handle:
        text = handle.read()
    found = []
    for block in _BLOCK.findall(text):
        doc = yaml.safe_load(block)
        if isinstance(doc, dict) and "controls" in doc:
            found.append((doc["id"], block))
    return found


def test_the_page_prints_the_shortest_pack_and_a_fuller_one():
    assert [pack_id for pack_id, _ in printed_packs()] == ["mfa-review", "internal-access"]


def test_every_printed_pack_loads_and_is_listed(tmp_path):
    with io.open(SHARED, encoding="utf-8") as handle:
        (tmp_path / "_evidence.yaml").write_text(handle.read(), encoding="utf-8")
    for pack_id, text in printed_packs():
        (tmp_path / ("pack.%s.yaml" % pack_id)).write_text(text, encoding="utf-8")
    folder = str(tmp_path)
    assert packs.invalid_packs(folder) == []
    assert packs.pack_ids(folder) == ["internal-access", "mfa-review"]


def test_the_shortest_pack_needs_every_key_the_page_says_it_needs(tmp_path):
    text = dict(printed_packs())["mfa-review"]
    path = tmp_path / "pack.mfa-review.yaml"
    for line, reason in (
            ("summary: Evidence that changes to second factors are recorded.",
             "pack.mfa-review.yaml: summary must be text."),
            ("    description: Every reset of a second factor leaves a record that names "
             "the user.", "pack.mfa-review.yaml: controls.0 (AP-1).description must be text.")):
        assert line in text
        folder = tmp_path / ("without-%d" % len(reason))
        folder.mkdir()
        (folder / path.name).write_text(text.replace(line + "\n", ""), encoding="utf-8")
        assert [entry["reason"] for entry in packs.invalid_packs(str(folder))] == [reason]
    # `why` is the one key of the example that may be left out
    folder = tmp_path / "without-why"
    folder.mkdir()
    (folder / path.name).write_text(
        text.replace("        why: Who changed a second factor, and how often.\n", ""),
        encoding="utf-8")
    assert packs.invalid_packs(str(folder)) == [] and packs.pack_ids(str(folder)) == [
        "mfa-review"]
