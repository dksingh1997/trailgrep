"""A preview says when it did not look at everything under the prefix.

The preview parses "the newest files" under a prefix. It finds them by walking the key
space, newest folder first, with a fixed number of list calls. Amazon S3 answers the
first 1,000 entries of a folder, and a store without folders is read for its first
2,000 keys. A folder that holds more was taken for the whole folder: files that were
not the newest were shown as the newest, and when the files that match came after the
part that was read, the answer was "No file under this prefix matches this source type
yet", or that none of the files there would be read.

Now the answer carries `scanned` (`list_calls`, `truncated`) whenever files were looked
for, and with `truncated` a warning says what that means for the files shown.
"""

import gzip
import io
import json
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from connections_conftest import ACCOUNT, TRAIL_PREFIX, trail_records, write_trail
from trailgrep.connections import discover as module
from trailgrep.objstore import ObjectInfo, S3Store
from trailgrep.sources import get_source

WHEN = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)
PAGE = 1000                   # entries of one folder that S3 answers
NOT_ALL = "Not everything under this prefix was listed"
NO_FILE = "No file under this prefix matches this source type yet."


def trail_key(number):
    """The key of the CloudTrail file with this number. Keys sort as the numbers do."""
    return "%s%s_CloudTrail_us-east-1_20261220T0000Z_file%04d.json.gz" % (
        TRAIL_PREFIX, ACCOUNT, number)


def trail_file(number):
    """One CloudTrail delivery file with one record, which carries the file's number."""
    record = trail_records(1)[0]
    record["eventID"] = "file-%04d" % number
    return gzip.compress(json.dumps({"Records": [record]}).encode("utf-8"))


class Bucket(object):
    """An S3 client over the objects of one bucket. One call answers `MaxKeys` entries
    of a folder in key order, folders and objects counted together, and says whether
    the folder holds more: what S3 does. Objects are newer the later their key sorts,
    as in a dated layout."""

    def __init__(self, objects):
        self.objects = dict(objects)
        self.order = {key: number for number, key in enumerate(sorted(self.objects))}
        self.calls = 0

    def list_objects_v2(self, Bucket, Prefix="", Delimiter="/", MaxKeys=PAGE):
        self.calls += 1
        folders, contents, more = [], [], False
        for key in sorted(self.objects):
            if not key.startswith(Prefix):
                continue
            rest = key[len(Prefix):]
            folder = Prefix + rest.split(Delimiter, 1)[0] + Delimiter \
                if Delimiter in rest else None
            if folder is not None and folders and folders[-1] == folder:
                continue
            if len(folders) + len(contents) >= MaxKeys:
                more = True
                break
            if folder is not None:
                folders.append(folder)
            else:
                contents.append({"Key": key, "Size": len(self.objects[key]), "ETag": '"e"',
                                 "LastModified": WHEN + timedelta(seconds=self.order[key])})
        return {"CommonPrefixes": [{"Prefix": folder} for folder in folders],
                "Contents": contents, "IsTruncated": more}

    def get_object(self, Bucket, Key, **asked):
        return {"Body": io.BytesIO(self.objects[Key]), "ETag": '"e"'}


class NoFolders(object):
    """A store of the contract (`trailgrep.objstore.ObjectStore`) and no more, as Azure
    Blob Storage is read: `list` gives every object under a prefix in key order."""

    def __init__(self, objects):
        self.objects = dict(objects)
        self.order = {key: number for number, key in enumerate(sorted(self.objects))}

    def list(self, prefix=""):
        for key in sorted(self.objects):
            if key.startswith(prefix):
                yield ObjectInfo(key=key, size=len(self.objects[key]), etag="e",
                                 last_modified=WHEN + timedelta(seconds=self.order[key]))

    def open(self, key):
        return io.BytesIO(self.objects[key])


def in_s3(svc, objects):
    """Put `objects` behind the storage account of the draft, as an S3 bucket."""
    client = Bucket(objects)
    svc.clients.object_store_factory = lambda account: S3Store("logs-example", client=client)
    return client


def preview(api, draft, url="/v1/connections/preview"):
    reply = api("POST", url, draft)
    assert reply.status == 200, reply.json_body()
    return reply.json_body()


def numbers(shown):
    """Which files the events of a preview came from, by the number in their record."""
    return sorted(int(event["parsed"]["eventID"].split("-")[1]) for event in shown["events"])


# --- a folder that holds more than S3 answers ---------------------------------------------


def test_files_behind_the_part_that_s3_answers_are_not_said_to_be_missing(
        api, svc, trail_draft):
    """A day's folder holds 1,000 files of another kind and then the CloudTrail files.
    One answer of S3 ends before them."""
    objects = {"%s000-inventory-%04d.csv" % (TRAIL_PREFIX, number): b"a,b\n"
               for number in range(PAGE)}
    objects.update({trail_key(number): trail_file(number) for number in range(3)})
    in_s3(svc, objects)
    shown = preview(api, trail_draft)
    said = " ".join(shown["warnings"])
    # Neither of the two things that were said before, and that were not so.
    assert NO_FILE not in said and "so none would be read" not in said
    assert NOT_ALL in said and "files that match may exist" in said
    assert shown["events"] == [] and shown["scanned"]["truncated"] is True


def test_files_from_a_folder_that_was_read_in_part_are_not_called_the_newest(
        api, svc, trail_draft):
    """A busy day: 1,200 CloudTrail files in one folder. S3 answers the first 1,000,
    so the newest of those are shown, and the answer says that newer ones may exist."""
    in_s3(svc, {trail_key(number): trail_file(number) for number in range(1200)})
    shown = preview(api, trail_draft)
    assert numbers(shown) == [997, 998, 999]            # the newest of what was read
    said = " ".join(shown["warnings"])
    assert NOT_ALL in said and "newer files than the ones shown here may exist" in said
    assert shown["scanned"]["truncated"] is True


def test_a_prefix_that_was_listed_whole_is_previewed_without_a_note(api, svc, trail_draft):
    client = in_s3(svc, {trail_key(number): trail_file(number) for number in range(PAGE)})
    shown = preview(api, trail_draft)
    assert numbers(shown) == [997, 998, 999]            # the newest there are
    assert shown["scanned"] == {"list_calls": client.calls, "truncated": False}
    assert shown["warnings"] == []


def test_a_prefix_without_a_matching_file_still_says_so_when_it_was_listed_whole(
        api, svc, trail_draft):
    in_s3(svc, {})
    shown = preview(api, trail_draft)
    assert shown["scanned"]["truncated"] is False
    assert len(shown["warnings"]) == 1 and shown["warnings"][0].startswith(NO_FILE)
    # Files of another kind only, all of them seen: none would be read, as before.
    in_s3(svc, {"%s000-inventory-%04d.csv" % (TRAIL_PREFIX, number): b"a,b\n"
                for number in range(PAGE)})
    shown = preview(api, trail_draft)
    assert shown["scanned"]["truncated"] is False
    assert len(shown["warnings"]) == 1 and "so none would be read" in shown["warnings"][0]


# --- the other ways not to see everything -------------------------------------------------


def test_a_walk_that_ran_out_of_list_calls_does_not_say_that_no_file_is_there(
        api, svc, bucket, trail_draft):
    """Forty empty folders sort after the account's folder, so the walk, which takes
    the last folder first, has used its list calls before it comes to the file."""
    write_trail(bucket, "20261220T1115Z_only", trail_records(1))
    for number in range(40):
        os.makedirs(os.path.join(str(bucket), "AWSLogs", "o-%02d" % number))
    shown = preview(api, trail_draft)
    said = " ".join(shown["warnings"])
    assert NO_FILE not in said and NOT_ALL in said
    assert shown["events"] == []
    assert shown["scanned"] == {"list_calls": 30, "truncated": True}


def test_a_walk_that_finds_its_files_within_its_list_calls_is_whole(
        api, svc, bucket, trail_draft):
    write_trail(bucket, "20261220T1115Z_only", trail_records(1))
    for number in range(20):
        os.makedirs(os.path.join(str(bucket), "AWSLogs", "o-%02d" % number))
    shown = preview(api, trail_draft)
    assert len(shown["events"]) == 1 and shown["warnings"] == []
    assert shown["scanned"]["truncated"] is False


def test_a_store_without_folders_says_when_it_was_not_read_to_its_end(api, svc, trail_draft):
    """Such a store is read from the start of its listing, so of 2,500 files in a
    dated layout the ones shown are among the first 2,000."""
    count = module.GENERIC_SCAN + 500
    store = NoFolders({trail_key(number): trail_file(number) for number in range(count)})
    svc.clients.object_store_factory = lambda account: store
    shown = preview(api, trail_draft)
    assert numbers(shown) and max(numbers(shown)) < module.GENERIC_SCAN
    assert NOT_ALL in " ".join(shown["warnings"]) and shown["scanned"]["truncated"] is True
    # The same store with what one read of it holds: whole, and the newest are shown.
    store = NoFolders({trail_key(number): trail_file(number) for number in range(50)})
    shown = preview(api, trail_draft)
    assert numbers(shown) == [47, 48, 49]
    assert shown["scanned"]["truncated"] is False and shown["warnings"] == []


def test_folders_deeper_than_the_walk_goes_are_said_to_be_left_out():
    deep = "/".join("level-%02d" % number for number in range(18)) + "/late.json"
    found, scanned = module.read_newest(NoFolders({deep: b"{}"}), "", lambda key: True)
    assert (found, scanned["truncated"]) == ([], True)
    near = "/".join("level-%02d" % number for number in range(10)) + "/near.json"
    found, scanned = module.read_newest(NoFolders({near: b"{}"}), "", lambda key: True)
    assert ([info.key for info in found], scanned["truncated"]) == ([near], False)


def test_the_list_of_newest_objects_is_what_it_was():
    """`newest_objects` gives the same objects as `read_newest`, without the second
    value, for the callers that only want a file to look at."""
    store = NoFolders({"logs/2026/12/%02d/app.json" % day: b"{}" for day in range(1, 21)})
    plain = module.newest_objects(store, "logs/", lambda key: True)
    found, scanned = module.read_newest(store, "logs/", lambda key: True)
    assert [info.key for info in plain] == [info.key for info in found] == [
        "logs/2026/12/%02d/app.json" % day for day in (20, 19, 18)]
    assert scanned == {"list_calls": 6, "truncated": False}
    assert module.newest_note(scanned, 3) is None and module.newest_note(None, 0) is None


# --- the other previews -------------------------------------------------------------------


def test_the_preview_of_an_index_rule_says_it_too(api, svc, bucket):
    account = api("POST", "/v1/storage-accounts", {
        "name": "Local", "type": "local", "path": str(bucket)}).json_body()
    draft = {"name": "Old trail", "source_type": "aws:cloudtrail", "index": "trail-archive",
             "storage_account_id": account["id"], "prefix": "AWSLogs/"}
    in_s3(svc, {trail_key(number): trail_file(number) for number in range(1200)})
    shown = preview(api, draft, "/v1/index-rules/preview")
    assert numbers(shown) == [997, 998, 999] and NOT_ALL in " ".join(shown["warnings"])
    assert shown["scanned"]["truncated"] is True
    # A rule whose files lie behind what was read said nothing at all.
    objects = {"%s000-inventory-%04d.csv" % (TRAIL_PREFIX, number): b"a,b\n"
               for number in range(PAGE)}
    objects[trail_key(1)] = trail_file(1)
    in_s3(svc, objects)
    shown = preview(api, draft, "/v1/index-rules/preview")
    assert shown["events"] == [] and "files that match may exist" in " ".join(
        shown["warnings"])
    assert shown["scanned"]["truncated"] is True
    # Listed whole: no note. Pasted samples: nothing was looked for, so no `scanned`.
    in_s3(svc, {trail_key(number): trail_file(number) for number in range(5)})
    shown = preview(api, draft, "/v1/index-rules/preview")
    assert numbers(shown) == [2, 3, 4]
    assert shown["scanned"]["truncated"] is False and shown["warnings"] == []
    pasted = preview(api, {"source_type": "aws:cloudtrail", "samples": trail_records(1)},
                     "/v1/index-rules/preview")
    assert "scanned" not in pasted


def test_a_preview_of_pasted_samples_has_looked_for_no_files(api, trail_draft):
    shown = preview(api, dict(trail_draft, samples=[json.dumps(trail_records(1)[0])]))
    assert shown["origin"] == "samples" and "scanned" not in shown


def notion_event(number):
    """One audit event as Notion sends it to a webhook."""
    event = json.loads(json.dumps(get_source("notion:audit").samples[0]))
    event["event"]["id"] = "notion-%04d" % number
    return event


def test_the_preview_of_what_a_connection_collected_says_it_too(api, svc, monkeypatch):
    """A push connection is previewed from the buffers its receiver wrote. They lie in
    Trailgrep's own store, in a folder per hour, and a busy hour holds more than S3
    answers of one folder."""
    made = api("POST", "/v1/connections", {"source_type": "notion:audit", "method": "push",
                                           "name": "Notion audit log"}).json_body()
    webhook = made["receiver"]["senders"]["webhook"]
    for number in range(2):
        sent = api(webhook["method"], urlsplit(webhook["url"]).path, notion_event(number),
                   headers=webhook["headers"])
        assert sent.status == 200, sent.json_body()
    shown = preview(api, {"connection_id": made["id"]})
    assert shown["origin"] == "collected" and len(shown["events"]) == 2
    assert shown["scanned"]["truncated"] is False and shown["warnings"] == []

    # The same connection after a busy hour, with its buffers in an S3 bucket.
    written = [info.key for info in svc.clients.system_store().list("collect/")]
    hour = written[0].rsplit("/", 1)[0]
    line = lambda number: gzip.compress(                           # noqa: E731
        (json.dumps(notion_event(number)) + "\n").encode("utf-8"))
    busy = S3Store("system-example", client=Bucket(
        {"%s/buffer-%04d.ndjson.gz" % (hour, number): line(number) for number in range(1200)}))
    monkeypatch.setattr(svc.clients, "system_store", lambda: busy)
    shown = preview(api, {"connection_id": made["id"]})
    assert shown["origin"] == "collected" and len(shown["events"]) == 3
    said = " ".join(shown["warnings"])
    assert "Not everything this connection has collected was looked at" in said
    assert "prefix" not in said                 # the person chose none for this source
    assert shown["scanned"]["truncated"] is True
