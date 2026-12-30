"""Bucket discovery says when it did not see the whole level it looked at.

Discovery walks the key space one level at a time. A folder is read whole. S3 answers
one page of a level and says whether there is more. Any other store (Azure Blob) is read
from the start of its listing for a fixed number of keys, and the folders seen in those
keys were taken for the folders of the bucket: one that sorts after them was not in the
answer, and `scanned.truncated` stayed false, which the console shows as "Looked at N
objects in the bucket." Now a level that holds more than was read sets `truncated`.
"""

import io
from datetime import datetime, timezone

from trailgrep.connections import discover as module
from trailgrep.objstore import ObjectInfo, S3Store

WHEN = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
TRAIL = ("cloudtrail/AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/20/"
         "111122223333_CloudTrail_us-east-1_20261220T1000Z_abcdEFGH1234abcd.json.gz")


class OtherStore(object):
    """An object store of the contract (`trailgrep.objstore.ObjectStore`): `list` gives
    every object under a prefix in key order, `open` gives its bytes."""

    def __init__(self, keys):
        self.keys = sorted(keys)
        self.listed = 0

    def list(self, prefix=""):
        for key in self.keys:
            if key.startswith(prefix):
                self.listed += 1
                yield ObjectInfo(key=key, size=10, etag="e", last_modified=WHEN)

    def open(self, key):
        return io.BytesIO(b'{"a": 1}\n')


def _found(archived):
    keys = ["archive/%05d.bin" % number for number in range(archived)] + [TRAIL]
    found = module.discover(OtherStore(keys), "")
    return [item["prefix"] for item in found["prefixes"]], found["scanned"]


def test_a_listing_that_fits_shows_both_folders():
    prefixes, scanned = _found(module.GENERIC_SCAN - 1)
    assert prefixes == ["archive/", "cloudtrail/"] and scanned["truncated"] is False


def test_a_folder_behind_the_keys_that_are_read_is_found_or_the_answer_says_it_was_cut():
    prefixes, scanned = _found(module.GENERIC_SCAN)
    assert "cloudtrail/" in prefixes or scanned["truncated"] is True, (
        "the bucket holds archive/ (%d objects) and cloudtrail/; discovery answered "
        "prefixes=%r with scanned=%r" % (module.GENERIC_SCAN, prefixes, scanned))


def test_a_level_of_exactly_the_keys_that_are_read_is_whole():
    store = OtherStore(["%05d.json" % number for number in range(module.GENERIC_SCAN)])
    children, objects, cut = module.read_level(store, "")
    assert (children, len(objects), cut) == ([], module.GENERIC_SCAN, False)
    store.keys.append("zz/later.json")
    children, objects, cut = module.read_level(store, "")
    assert (children, len(objects), cut) == ([], module.GENERIC_SCAN, True)
    # One key past the ones that are used is read, and no more of the bucket.
    assert store.listed == 2 * module.GENERIC_SCAN + 1


def test_a_cut_is_said_when_discovery_starts_at_a_prefix():
    keys = ["logs/app/%05d.json" % number for number in range(module.GENERIC_SCAN + 5)]
    found = module.discover(OtherStore(keys + ["logs/zz/late.json", "other/a.json"]),
                            "logs/")
    assert [item["prefix"] for item in found["prefixes"]] == ["logs/app/"]
    assert found["scanned"]["truncated"] is True


def test_an_empty_store_and_a_small_one_are_not_cut():
    assert module.discover(OtherStore([]), "")["scanned"]["truncated"] is False
    found = module.discover(OtherStore(["a/1.json", "b/2.json"]), "")
    assert found["scanned"]["truncated"] is False
    assert module.list_level(OtherStore(["a/1.json", "top.json"]), "")[0] == ["a/"]


class OnePage(object):
    """An S3 client that answers a level with one page and says there is more."""

    def __init__(self, more):
        self.more = more

    def list_objects_v2(self, **request):
        assert request["Delimiter"] == "/"
        if request["Prefix"]:
            return {"Contents": [], "IsTruncated": False}
        return {"CommonPrefixes": [{"Prefix": "archive/"}],
                "Contents": [{"Key": "top.json", "Size": 3, "ETag": '"e"',
                              "LastModified": WHEN}],
                "IsTruncated": self.more}


def test_an_s3_level_with_more_than_one_page_is_said_to_be_cut():
    whole = module.discover(S3Store("logs-example", client=OnePage(False)), "")
    assert whole["scanned"]["truncated"] is False
    cut = module.discover(S3Store("logs-example", client=OnePage(True)), "")
    assert [item["prefix"] for item in cut["prefixes"]] == \
        [item["prefix"] for item in whole["prefixes"]]
    assert cut["scanned"]["truncated"] is True
