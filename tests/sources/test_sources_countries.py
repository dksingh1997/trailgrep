"""`ecs.source.geo.country_iso_code` is the ISO 3166-1 two-letter code for every source
that says which country an address is in, however the source spells it."""

import pytest

from trailgrep.core import flatten
from trailgrep.sources import get_source
from trailgrep.sources._common import country_code
from trailgrep.sources._countries import _KNOWN


def codes(source_id):
    source = get_source(source_id)
    return [flatten(source.normalize(sample)).get("source.geo.country_iso_code", [None])[0]
            for sample in source.samples if isinstance(sample, dict)]


def test_the_table_is_iso_3166_1():
    assert len(_KNOWN["two"]) == 249 and len(_KNOWN["three"]) == 249
    assert all(len(code) == 2 and code.isupper() for code in _KNOWN["two"])
    assert set(_KNOWN["three"].values()) == set(_KNOWN["two"])
    assert set(_KNOWN["names"].values()) == set(_KNOWN["two"])


@pytest.mark.parametrize("written, code", [
    ("Ireland", "IE"), ("ireland", "IE"), ("  IRELAND ", "IE"), ("IE", "IE"), ("ie", "IE"),
    ("IRL", "IE"), ("irl", "IE"), ("Netherlands", "NL"), ("The Netherlands", "NL"),
    ("nld", "NL"), ("United States", "US"), ("United States of America", "US"),
    ("usa", "US"), ("United Kingdom", "GB"), ("UK", "GB"), ("Russian Federation", "RU"),
    ("Russia", "RU"), ("Korea, Republic of", "KR"), ("South  Korea", "KR"),
    ("Czech Republic", "CZ"), ("Czechia", "CZ"), ("Viet Nam", "VN"), ("Vietnam", "VN"),
    ("U.S. Virgin Islands", "VI"), ("Hong Kong", "HK"),
])
def test_a_country_is_read_as_its_code_its_three_letters_or_its_name(written, code):
    assert country_code(written) == code


@pytest.mark.parametrize("written", [
    "Atlantis", "XX", "ZZZ", "", "   ", None, 5, ["IE"], "Unknown", "-", "Europe", "EU"])
def test_what_is_no_country_is_left_unset(written):
    assert country_code(written) is None


def test_identity_sources_that_name_a_country_in_words_write_the_code():
    assert codes("okta:system")[:2] == ["IE", "NL"]
    assert codes("duo:auth") == ["IE", "NL"]
    assert codes("duo:admin")[:2] == ["IE", "NL"]
    assert codes("atlassian:audit") == ["IE", "NL"]
    okta = get_source("okta:system")
    event = dict(okta.samples[0], client=dict(
        okta.samples[0]["client"], geographicalContext={"country": "Atlantis"}))
    assert "geo" not in okta.normalize(event).get("source", {})      # unknown: unset
    event["client"]["geographicalContext"] = None
    assert "geo" not in okta.normalize(event).get("source", {})
    duo = get_source("duo:auth")
    assert "geo" not in duo.normalize(duo.samples[0].__class__(
        duo.samples[0], access_device={"ip": "198.51.100.7",
                                       "location": {"country": None}}))["source"]


def test_sources_that_already_carried_a_code_keep_it_and_other_spellings_are_read():
    assert codes("github:audit")[:2] == ["IE", "NL"]
    assert codes("fastly:http")[:2] == ["IE", "NL"]          # written `ireland`
    assert "US" in codes("gcp:vpcflow")                       # written `usa`
    for source_id in ("entra:signin", "1password:events", "auth0:logs"):
        found = [code for code in codes(source_id) if code]
        assert found and all(len(code) == 2 and code.isupper() for code in found), source_id
