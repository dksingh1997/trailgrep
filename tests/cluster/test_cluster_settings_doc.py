"""`docs/architecture/cluster-settings.json` says what the code does: every default in
it is the constant of the code, and every option it names is an option of the command.
"""

import json
import os
import subprocess
import sys
import time
from typing import Any, Dict, List

import pytest

from trailgrep.cli import parser as cli_parser
from trailgrep.cli.commands import node
from trailgrep.cluster import ingestnode, remotefan, searchnode, signing
from trailgrep import objstore
from trailgrep.engine import EngineError, registry
from trailgrep.engine.chunk import (codec, commit, fanout, maintain, native, receipt, remote,
                                    rows, search, segment, store, tokenindex)
from trailgrep.engine.chunk import engine as chunk_engine
from trailgrep.objstore import lease

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, "src")
PATH = os.path.join(ROOT, "docs", "architecture", "cluster-settings.json")
#: `started` hands back whole numbers: seconds are asked for in milliseconds.
MILLISECONDS = 1000
#: A segment of this many bytes has a size of eleven digits.
TEN_GB = 10 ** 10
#: An identity of an index, as the examples of the names give it.
UID = "5f3a9c0d2b7e4a18"

with open(PATH, encoding="utf-8") as handle:
    DOC = json.load(handle)


def options_of(*path):
    """The options of one command, by their long names."""
    for found, command, _ in cli_parser.walk(cli_parser.build_parser()):
        if tuple(found) == path:
            return dict((flag, action) for action in command._actions
                        for flag in action.option_strings if flag.startswith("--"))
    raise AssertionError("no command %s" % " ".join(path))


def started(code: str, variables: Dict[str, str]) -> List[int]:
    """The whole numbers a new process prints for `code`, with `variables` in its
    environment and no other setting of the chunk engine."""
    env = dict((name, value) for name, value in os.environ.items()
               if not name.startswith("TRAILGREP_CHUNK_"))
    env["PYTHONPATH"] = SRC
    env.update(variables)
    out = subprocess.run([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE,
                         check=True)
    return [int(word) for word in out.stdout.decode().split()]


def node_workers(entry: Dict[str, Any], option: Any, variable: str, least: int) -> None:
    """`--workers` of a node as the document gives it: no fixed number, the variable of
    the node first, else one process for each processor, up to the most a node takes."""
    assert option.default is None
    assert entry["default"].startswith(variable + " in the environment of the node, else ")
    assert "one for each processor" in entry["default"]
    assert entry["default"].endswith("at most %d" % node.MAX_WORKERS)
    assert entry["range"] == [least, node.MAX_WORKERS]
    assert node.default_workers() == max(1, min(os.cpu_count() or 1, node.MAX_WORKERS))


def engine_at(root: Any, bucket: bool, cache: str) -> chunk_engine.ChunkEngine:
    """An engine on the folder `root`/data, read as a folder or as a bucket."""
    return chunk_engine.ChunkEngine(str(root / "data"), scan_workers=0, as_bucket=bucket,
                                    cache_dir=str(root / cache), lease_settle=0,
                                    grace_seconds=0)


def event(number: int) -> Dict[str, Any]:
    return {"_time": "2026-12-20T10:00:00Z", "_type": "custom:json", "_id": str(number),
            "n": number}


def stored(root: Any, start: str) -> Dict[str, bytes]:
    """What is stored under `root` whose name begins with `start`, by name."""
    return dict((path.name, path.read_bytes()) for path in (root / "data").rglob(start + "*")
                if path.is_file() and not path.name.endswith(".tmp"))


def swept_after(root: Any, engine: chunk_engine.ChunkEngine, seconds: float) -> None:
    """One sweep of the index `t` with its lock held, as a tidy makes it, after nobody
    touched what is stored for `seconds`."""
    then = time.time() - seconds
    for path in (root / "data").rglob("*"):
        if path.is_file():
            os.utime(str(path), (then, then))
    folder = engine._folder("t")
    folder.refresh()
    with folder.locked():
        folder.sweep()
    folder.refresh()


def test_the_built_in_engine_is_the_default_and_is_named_first():
    assert DOC["engine_default"] == registry.DEFAULT_PROVIDER
    assert DOC["engine_order"] == list(registry.BUILT_IN) == registry.provider_names()[:3]
    assert DOC["engine"].startswith(registry.DEFAULT_PROVIDER + " ")
    named = DOC["shared_by_every_machine"][registry.PROVIDER_VARIABLE]
    assert named["value"] == named["default"] == registry.DEFAULT_PROVIDER
    quickwit = DOC["quickwit_setup"]
    assert quickwit[registry.PROVIDER_VARIABLE] == registry.BUILT_IN[1]
    # The address of a service with no engine named is refused, as the document says.
    assert registry.is_service(quickwit[registry.URL_VARIABLE])
    assert "refused" in quickwit["name_the_engine"]
    with pytest.raises(registry.ProviderError):
        registry.open_engine(url=quickwit[registry.URL_VARIABLE], environ={})


def test_the_server_settings_have_the_defaults_of_the_code():
    server = DOC["server"]
    settings = server["settings"]
    assert settings["TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT"]["default_seconds"] == \
        remotefan.DEFAULT_TIMEOUT
    assert remotefan.TIMEOUT_VARIABLE == "TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT"
    assert settings[remotefan.CONNECT_VARIABLE]["default_seconds"] == remotefan.DEFAULT_CONNECT
    assert settings[remotefan.PROBE_VARIABLE]["default_seconds"] == remotefan.DEFAULT_PROBE
    assert settings[remotefan.PROBE_VARIABLE]["misses"] == remotefan.PROBE_MISSES
    assert settings[remotefan.HEDGE_VARIABLE]["default_seconds"] == remotefan.DEFAULT_HEDGE
    assert settings["TRAILGREP_CHUNK_SCAN_MIN_ROWS"]["default"] == fanout.MIN_ROWS
    values = settings[search.GROUP_VALUES_VARIABLE]
    assert values["default"] == search.DEFAULT_GROUP_VALUES
    assert values["range"] == [0, search.MOST_GROUP_VALUES]
    assert "at most %d" % fanout.MAX_WORKERS in settings["TRAILGREP_CHUNK_SCAN_WORKERS"]["default"]
    assert settings["TRAILGREP_CHUNK_CACHE_BYTES"]["default"] == \
        "%dGiB" % (remote.DEFAULT_CACHE_BYTES >> 30)
    for role in (settings, DOC["readers"]["settings"]):
        assert role[remote.CACHE_FREE_VARIABLE]["default"] == \
            "%dMiB" % (remote.DEFAULT_CACHE_FREE >> 20)
    assert remote.CACHE_FREE_VARIABLE == "TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES"
    assert settings["TRAILGREP_CHUNK_GRACE_SECONDS"]["default_seconds"] == \
        remote.DEFAULT_GRACE_SECONDS
    fixed = server["fixed_in_code"]
    assert fixed["node_health_check_every_seconds"] == remotefan.REFRESH_SECONDS
    assert fixed["node_health_timeout_seconds"] == remotefan._HEALTH_TIMEOUT
    assert fixed["fewest_chunks_before_a_search_is_spread"] == fanout.MIN_CHUNKS
    assert fixed["threads_that_talk_to_nodes"] == remotefan._MAX_THREADS
    assert fixed["threads_that_ask_nodes_whether_they_are_there"] == remotefan._LOOKERS
    assert fixed["aggregations_remembered_as_not_answered_by_counts"] == \
        search._ONE_BY_ONE_KEPT
    assert "side by side" in server["settings"][remotefan.PROBE_VARIABLE]["meaning"]


def test_the_reader_settings_are_those_of_the_command():
    readers = DOC["readers"]
    options = options_of("node", "search")
    for name in readers["settings"]:
        if name.startswith("--"):
            assert name in options, name
    assert readers["settings"]["--listen"]["default"] == \
        "127.0.0.1:%d" % searchnode.DEFAULT_PORT == options["--listen"].default
    fixed = readers["fixed_in_code"]
    assert fixed["largest_request_bytes"] == searchnode.MAX_REQUEST_BYTES
    assert fixed["signature_valid_for_seconds"] == signing.WINDOW_SECONDS
    assert fixed["in_process_scans_at_once"] == 1
    # What a node keeps in memory of its answers: the size of the replies is a setting,
    # the other numbers are in the code.
    kept = readers["settings"][searchnode.REPLY_CACHE_VARIABLE]
    assert kept["default"] == "%dMiB" % (searchnode._REPLY_BYTES >> 20)
    assert searchnode.REPLY_CACHE_VARIABLE == "TRAILGREP_CHUNK_REPLY_CACHE_BYTES"
    assert fixed["replies_kept_at_most"] == searchnode._REPLY_ENTRIES
    assert fixed["largest_reply_kept_bytes"] == searchnode._REPLY_ITEM_BYTES
    assert fixed["scan_answers_kept_bytes"] == searchnode._SCAN_BYTES
    assert fixed["scan_answers_kept_at_most"] == searchnode._SCAN_ENTRIES
    assert fixed["largest_scan_answer_kept_bytes"] == searchnode._SCAN_ITEM_BYTES
    node_workers(readers["settings"]["--workers"], options["--workers"],
                 node.SEARCH_WORKERS_VARIABLE, 0)
    assert node.SEARCH_WORKERS_VARIABLE == fanout.WORKERS_VARIABLE
    assert DOC["shared_by_every_machine"]["TRAILGREP_CLUSTER_KEY"]["min_length"] == \
        signing.MIN_KEY_LENGTH
    for word in readers["command"].split():
        if word.startswith("--"):
            assert word in options, word


def test_the_writer_settings_are_those_of_the_command():
    writers = DOC["writers"]
    options = options_of("node", "ingest")
    settings = writers["settings"]
    for name in settings:
        assert name in options, name
    node_workers(settings["--workers"], options["--workers"], node.INGEST_WORKERS_VARIABLE, 1)
    assert settings["--partitions"]["default"] == options["--partitions"].default == \
        ingestnode.DEFAULT_PARTITIONS
    assert settings["--batch-events"]["default"] == options["--batch-events"].default == \
        ingestnode.DEFAULT_BATCH_EVENTS
    assert settings["--lease-seconds"]["default"] == options["--lease-seconds"].default == \
        lease.LEASE_SECONDS
    assert settings["--interval"]["default_seconds"] == options["--interval"].default
    assert settings["--profile"]["default"] == options["--profile"].default
    # No fixed value: the variable of the node says it when the option is not given.
    assert options["--all-files"].default is None
    assert settings["--all-files"]["default"].startswith(
        node.INGEST_ALL_FILES_VARIABLE + " in the environment of the node")
    assert settings["--all-files"]["default"].endswith("else false")
    fixed = writers["fixed_in_code"]
    assert fixed["clock_difference_allowed_seconds"] == lease.MARGIN_SECONDS
    assert fixed["engine_request_retried_after_seconds"] == ingestnode.RETRY_SECONDS
    assert fixed["engine_failures_in_a_row_before_a_worker_gives_up"] == ingestnode.MAX_FAILURES
    assert fixed["attempts_to_read_a_damaged_file"] == ingestnode.MAX_ATTEMPTS
    again = writers["worker_processes"]
    assert again[ingestnode.RESTARTS_VARIABLE]["default"] == ingestnode.DEFAULT_RESTARTS
    assert again[ingestnode.RESTARTS_VARIABLE]["range"] == [0, ingestnode.MOST_RESTARTS]
    assert again["fixed_in_code"]["seconds_between_two_starts"] == ingestnode.RESTART_SECONDS
    assert ingestnode.RESTARTS_VARIABLE in DOC["failures"]["worker_process_of_a_writer_killed"]
    assert "%s (writers, %d)" % (ingestnode.RESTARTS_VARIABLE, ingestnode.DEFAULT_RESTARTS) \
        in DOC["failure_handling_you_can_set"]
    assert fixed["largest_request_bytes"] == ingestnode.DEFAULT_BATCH_BYTES
    assert fixed["source_listed_again_every_seconds"] == ingestnode.DEFAULT_LIST_SECONDS
    assert fixed["index_merge_lease_seconds"] == remote.LEASE_SECONDS
    assert "8,000" not in json.dumps(DOC) or maintain.DEFAULT_CHUNK_ROWS == 8000
    sizes = writers["sizes_of_what_is_written"]
    assert sizes[maintain.ROWS_VARIABLE]["default"] == maintain.DEFAULT_CHUNK_ROWS
    assert sizes[maintain.SEGMENT_CHUNKS_VARIABLE]["default"] == \
        maintain.DEFAULT_MAX_SEGMENT_CHUNKS == 256
    assert sizes[maintain.MERGE_AT_VARIABLE]["default"] == maintain.DEFAULT_COMPACT_AT
    slices = sizes[tokenindex.SLICE_VARIABLE]
    assert slices["default"] == tokenindex.DEFAULT_SLICE_PAIRS
    assert slices["range"] == [64, 1 << 22]
    # How the streams of a chunk are compressed changes its size and nothing else.
    assert sizes[store.COMPRESSION_VARIABLE] == dict(
        sizes[store.COMPRESSION_VARIABLE], default="auto", choices=["auto", "deflate"])
    within = sizes[store.DEFLATE_WITHIN_VARIABLE]
    assert within["default"] == round(codec._DEFLATE_WITHIN * 100)
    assert within["range"] == [0, store.DEFLATE_WITHIN_MOST]
    # What was fixed in the code and is a setting now is listed as a setting only.
    assert list(sizes["fixed_in_code"]) == ["largest_chunk_text_bytes"]
    for word in writers["command"].split():
        if word.startswith("--"):
            assert word in options, word


def test_the_sizes_of_what_is_written_have_the_ranges_of_the_code():
    sizes = DOC["writers"]["sizes_of_what_is_written"]
    names = [maintain.ROWS_VARIABLE, maintain.SEGMENT_CHUNKS_VARIABLE,
             maintain.MERGE_AT_VARIABLE]
    code = ("from trailgrep.engine.chunk import maintain as m; "
            "print(m.CHUNK_ROWS, m.MAX_SEGMENT_CHUNKS, m.COMPACT_AT)")
    assert started(code, {}) == [sizes[name]["default"] for name in names]
    # A value outside the range is moved to the nearest end of it.
    assert started(code, dict.fromkeys(names, "1")) == [
        sizes[name]["range"][0] for name in names]
    assert started(code, dict.fromkeys(names, "99999999")) == [
        sizes[name]["range"][1] for name in names]


def test_what_writes_a_chunk_is_what_the_code_reads():
    chosen = DOC["writers"]["what_writes_a_chunk"]
    assert list(chosen) == [native.WRITE_VARIABLE, store.WRITE_THREADS_VARIABLE,
                            store.WRITE_AUTO_THREADS_VARIABLE, store.WRITE_THREAD_BYTES_VARIABLE,
                            "index_keys", "fixed_in_code"]
    writer = chosen[native.WRITE_VARIABLE]
    assert store.NATIVE_WRITE_VARIABLE == native.WRITE_VARIABLE
    assert writer["choices"] == list(native._WRITE_MODES) == list(store.NATIVE_WRITE_MODES)
    assert writer["default"] == native._WRITE_MODES[0] == "auto"
    assert native.MODE_VARIABLE in writer["meaning"]
    threads = chosen[store.WRITE_THREADS_VARIABLE]
    assert threads["default"] == "auto"
    assert threads["range"] == [1, store.WRITE_THREADS_MOST]
    assert store.WRITE_AUTO_THREADS_VARIABLE in threads["meaning"]
    # What the library takes by itself, what a claimer of an ingest node is given, and
    # from how much text on: settings, with the numbers the code has when they are unset.
    most = chosen[store.WRITE_AUTO_THREADS_VARIABLE]
    assert most["default"] == store.WRITE_AUTO_THREADS == native.AUTO_THREADS \
        == ingestnode.WRITER_THREADS_MOST
    assert most["range"] == [1, store.WRITE_THREADS_MOST]
    assert ingestnode.WRITER_THREADS_AUTO_VARIABLE == store.WRITE_AUTO_THREADS_VARIABLE
    size = chosen[store.WRITE_THREAD_BYTES_VARIABLE]
    assert size["default"] == store.WRITE_THREAD_BYTES == native.THREAD_BYTES == 1 << 18
    assert size["range"] == [0, store.WRITE_THREAD_BYTES_MOST]
    # The numbers that are no settings: the most threads the library ever takes, and
    # what a token is, which the library and the Python tokenizer must agree on.
    assert chosen["fixed_in_code"] == {
        "threads_at_most": store.WRITE_THREADS_MOST,
        "longest_token_indexed": rows._MAX_TOKEN,
        "most_digits_of_a_number_in_a_pair_key": 3}
    assert rows.pair_keys(["999", "999"]) == ["999.999"] and not rows.pair_keys(["1000", "1"])
    with open(os.path.join(ROOT, "native", "trailgrep-core", "src", "tokens.rs"),
              encoding="utf-8") as handle:
        tokens = handle.read()
    assert "const MAX_TOKEN: usize = %d;" % rows._MAX_TOKEN in tokens
    assert "const SHORT_NUMBER: usize = 3;" in tokens
    assert native.WRITE_VARIABLE in chosen["index_keys"]
    with open(os.path.join(ROOT, "native", "trailgrep-core", "src", "write.rs"),
              encoding="utf-8") as handle:
        library = handle.read()
    assert "const MOST_THREADS: usize = %d;" % store.WRITE_THREADS_MOST in library
    # What the library has for the two when it is called with none (its own tests).
    assert "const OWN_THREADS: usize = %d;" % most["default"] in library
    assert "const THREAD_BYTES: usize = 1 << 18;" in library
    # The settings are read when the engine opens, and a value out of range is refused.
    code = ("from trailgrep.engine.chunk.store import Formats; made = Formats(use_native=False); "
            "print(made.write_threads, made.write_auto_threads, made.write_thread_bytes)")
    usual = [0, most["default"], size["default"]]
    assert started(code, {}) == usual
    assert started(code, {store.WRITE_THREADS_VARIABLE: "auto"}) == usual
    for at, name, entry in ((0, store.WRITE_THREADS_VARIABLE, threads),
                            (1, store.WRITE_AUTO_THREADS_VARIABLE, most),
                            (2, store.WRITE_THREAD_BYTES_VARIABLE, size)):
        for value in entry["range"]:
            wanted = list(usual)
            wanted[at] = value
            assert started(code, {name: str(value)}) == wanted
        for value in (entry["range"][0] - 1, entry["range"][1] + 1):
            with pytest.raises(subprocess.CalledProcessError):
                started(code, {name: str(value)})


def test_the_command_that_writes_segments_again_is_a_command():
    rewrite = DOC["writers"]["rewrite_what_is_there"]
    words = rewrite["command"].split()
    assert words[0] == "trailgrep"
    options = options_of(*words[1:])
    for name in rewrite["options"]:
        assert name in options, name
    for name in (maintain.SEGMENT_CHUNKS_VARIABLE, "slices", "footers object"):
        assert name in rewrite["does"], name


def test_tidying_an_index_is_what_the_code_does(monkeypatch):
    tidying = DOC["writers"]["tidying_an_index"]
    assert list(tidying) == ["is", chunk_engine.MAINTENANCE_VARIABLE, "fixed_in_code"]
    entry = tidying[chunk_engine.MAINTENANCE_VARIABLE]
    assert entry["default"] == 1 and entry["values"] == [1, 0]
    monkeypatch.delenv(chunk_engine.MAINTENANCE_VARIABLE, raising=False)
    assert chunk_engine.background_maintenance() is True
    for value, wanted in (("1", True), ("0", False), (" 0 ", False), ("", True)):
        monkeypatch.setenv(chunk_engine.MAINTENANCE_VARIABLE, value)
        assert chunk_engine.background_maintenance() is wanted
    for value in ("yes", "off", "2", "-1"):
        monkeypatch.setenv(chunk_engine.MAINTENANCE_VARIABLE, value)
        with pytest.raises(EngineError, match=chunk_engine.MAINTENANCE_VARIABLE):
            chunk_engine.background_maintenance()
    fixed = tidying["fixed_in_code"]
    queue = chunk_engine._Maintenance()
    try:
        assert fixed["threads_of_a_worker_process"] == queue._pool._max_workers == 1
        # One round for an index waits; a second offer for it is the same round.
        assert fixed["rounds_that_wait_for_an_index_at_most"] == 1
    finally:
        queue.close()


def test_how_a_bucket_is_read_has_the_defaults_and_ranges_of_the_code():
    again = DOC["how_a_bucket_is_read"]["fixed_in_code"]
    assert again["pauses_before_a_small_object_is_read_again_from_its_start_seconds"] == \
        list(objstore.CONTROL_READ_PAUSES)
    reading = DOC["how_a_bucket_is_read"]["settings"]
    footers = DOC["footers_object"]["settings"]
    assert sorted(footers) == sorted([remote.FOOTERS_SEGMENTS_VARIABLE,
                                      remote.FOOTERS_SECONDS_VARIABLE])
    assert sorted(list(reading) + list(footers)) == sorted(remote.SETTINGS)
    for name, (default, low, high) in remote.SETTINGS.items():
        entry = footers[name] if name in footers else reading[name]
        assert entry["range"] == [low, high], name
        if name.endswith("_BYTES"):
            assert entry["default_bytes"] == default, name
            assert remote._size(entry["default"], name, -1) == default, name
        elif name.endswith("_SECONDS"):
            assert entry["default_seconds"] == default, name
        else:
            assert entry["default"] == default, name


def test_connections_to_the_store_have_the_defaults_and_ranges_of_the_code():
    from trailgrep.aws import pool

    kept = DOC["how_a_bucket_is_read"]["connections_to_the_store"]
    assert kept["code"] == "src/trailgrep/aws/pool.py"
    settings = kept["settings"]
    assert sorted(settings) == sorted([pool.IDLE_CONNECTIONS_VARIABLE,
                                       pool.IDLE_SECONDS_VARIABLE, pool.AGE_SECONDS_VARIABLE])
    entry = settings[pool.IDLE_CONNECTIONS_VARIABLE]
    assert (entry["default"], entry["range"]) == (
        pool.DEFAULT_IDLE_CONNECTIONS, [0, pool.MOST_IDLE_CONNECTIONS])
    entry = settings[pool.IDLE_SECONDS_VARIABLE]
    assert (entry["default_seconds"], entry["range"]) == (
        pool.DEFAULT_IDLE_SECONDS, [pool.LEAST_IDLE_SECONDS, pool.MOST_IDLE_SECONDS])
    entry = settings[pool.AGE_SECONDS_VARIABLE]
    assert (entry["default_seconds"], entry["range"]) == (
        pool.DEFAULT_AGE_SECONDS, [pool.LEAST_AGE_SECONDS, pool.MOST_AGE_SECONDS])
    # What is written there is what an empty environment gives, and the ends hold.
    assert pool.limits({}) == (16, 4.0, 300.0)
    assert pool.limits({pool.IDLE_CONNECTIONS_VARIABLE: "999", pool.IDLE_SECONDS_VARIABLE:
                        "0", pool.AGE_SECONDS_VARIABLE: "0"}) == (256, 0.1, 1.0)


def test_retries_of_a_request_to_the_store_have_the_defaults_and_ranges_of_the_code():
    from trailgrep.aws import retries
    from trailgrep.aws.retries import Retries

    told = DOC["how_a_bucket_is_read"]["retries_of_a_request_to_the_store"]
    assert told["code"] == "src/trailgrep/aws/retries.py"
    settings = told["settings"]
    assert sorted(settings) == sorted([
        retries.ATTEMPTS_VARIABLE, retries.RETRY_SECONDS_VARIABLE,
        retries.RETRY_MAX_SECONDS_VARIABLE, retries.REQUEST_SECONDS_VARIABLE,
        retries.BODY_RESUMES_VARIABLE])
    entry = settings[retries.ATTEMPTS_VARIABLE]
    assert (entry["default"], entry["range"]) == (
        retries.DEFAULT_ATTEMPTS, [retries.LEAST_ATTEMPTS, retries.MOST_ATTEMPTS])
    entry = settings[retries.RETRY_SECONDS_VARIABLE]
    assert (entry["default_seconds"], entry["range"]) == (
        retries.DEFAULT_RETRY_SECONDS,
        [retries.LEAST_RETRY_SECONDS, retries.MOST_RETRY_SECONDS])
    entry = settings[retries.RETRY_MAX_SECONDS_VARIABLE]
    assert (entry["default_seconds"], entry["range"]) == (
        retries.DEFAULT_RETRY_MAX_SECONDS,
        [retries.LEAST_RETRY_MAX_SECONDS, retries.MOST_RETRY_MAX_SECONDS])
    entry = settings[retries.REQUEST_SECONDS_VARIABLE]
    assert (entry["default_seconds"], entry["range"]) == (
        retries.DEFAULT_REQUEST_SECONDS,
        [retries.LEAST_REQUEST_SECONDS, retries.MOST_REQUEST_SECONDS])
    entry = settings[retries.BODY_RESUMES_VARIABLE]
    assert (entry["default"], entry["range"]) == (
        retries.DEFAULT_BODY_RESUMES, [0, retries.MOST_BODY_RESUMES])
    # What is written there is what an empty environment gives, and the ends hold.
    assert retries.settings({}) == (5, 0.5, 20.0, 60.0, 3)
    assert retries.settings({
        retries.ATTEMPTS_VARIABLE: "0", retries.RETRY_SECONDS_VARIABLE: "0",
        retries.RETRY_MAX_SECONDS_VARIABLE: "0", retries.REQUEST_SECONDS_VARIABLE: "0",
        retries.BODY_RESUMES_VARIABLE: "-1"}) == (1, 0.01, 0.01, 1.0, 0)
    assert retries.settings({
        retries.ATTEMPTS_VARIABLE: "999", retries.RETRY_SECONDS_VARIABLE: "999",
        retries.RETRY_MAX_SECONDS_VARIABLE: "9999", retries.REQUEST_SECONDS_VARIABLE: "99999",
        retries.BODY_RESUMES_VARIABLE: "999"}) == (20, 60.0, 600.0, 3600.0, 20)
    # The table of what the waits add up to is what the code waits.
    table = told["waits_of_one_call_add_up_to_seconds"]
    assert sorted(table, key=lambda name: int(name.split("_")[0])) == [
        "%d_attempts" % (attempts,) for attempts in range(5, 11)]
    for attempts in range(5, 11):
        assert tuple(table["%d_attempts" % (attempts,)]) == Retries(attempts=attempts).span()
    # The statuses that are sent again are those of the two clients.
    from trailgrep.aws import s3
    from trailgrep.objstore import azure
    assert sorted(s3.RETRY_STATUSES) == [429, 500, 502, 503, 504]
    assert sorted(azure.RETRY_STATUSES) == [408, 429, 500, 502, 503, 504]
    assert "429, 500, 502, 503 or 504" in told["sent_again"] and "408" in told["sent_again"]
    # The row of the failure table names the setting and the numbers of five attempts.
    away = DOC["failures"]["store_away_for_some_seconds"]
    assert retries.ATTEMPTS_VARIABLE in away
    assert "5 times" in away and "3.75 to 7.5 seconds" in away
    assert "25.75 to 51.5 seconds" in away
    assert retries.BODY_RESUMES_VARIABLE in DOC["failures"][
        "connection_to_the_bucket_drops_in_the_middle_of_a_chunk"]


def test_the_commit_record_is_the_one_the_code_writes():
    record = DOC["commit_record"]
    assert record["object"].startswith(
        "<index>/%s<number, 12 digits>-<identity of the index>" % commit.PREFIX)
    assert commit.name_of(1) == commit.PREFIX + "000000000001"
    assert commit.name_of(1, "5f3a9c0d2b7e4a18") == commit.PREFIX + "000000000001-5f3a9c0d2b7e4a18"
    assert list(record["settings"]) == [store.SEAL_VARIABLE]
    seal = record["settings"][store.SEAL_VARIABLE]
    assert seal["default_seconds"] == {"in_a_bucket": store.DEFAULT_SEAL_SECONDS,
                                       "in_a_folder": store.FOLDER_SEAL_SECONDS}
    assert (store.IndexFolder.seal_wait, remote.IndexBucket.seal_wait) == (
        store.FOLDER_SEAL_SECONDS, store.DEFAULT_SEAL_SECONDS)
    assert seal["range"] == [0, 86400]
    assert record["a_deletion"].startswith("one record")
    assert "once" in DOC["failures"]["search_beside_a_deletion"]
    assert record["fixed_in_code"][
        "a_rewritten_segment_no_record_names_is_removed_after_seconds"] == store.STALE_SECONDS
    assert store.SEAL_VARIABLE in record["new_events"]
    for name in ("a_segment_the_record_names_is_gone", "the_record_is_gone"):
        assert "trailgrep engine repair --index NAME" in record[name]
    assert "--without-record" in record["the_record_is_gone"]
    assert "--without-record" in options_of("engine", "repair")
    assert "when the index is created" in record["written_by"]
    failures = DOC["failures"]
    assert "409" in failures["writer_paused_while_it_merged_or_deleted"]
    for name in ("segment_lost_from_the_bucket_or_the_disk",
                 "commit_record_lost_or_not_copied"):
        assert "trailgrep engine repair --index NAME" in failures[name]
    assert "--without-record" in failures["commit_record_lost_or_not_copied"]
    assert "commit record" in DOC["server"]["settings"][remote.LIST_VARIABLE]["meaning"]
    # A record is written from a look that holds what its writer knows, or not at all,
    # and a file that a listing left out is asked for by its name before it counts as
    # gone: for as long as the setting says, and for as many records as the code asks.
    for word in (store.RECEIPT_WAIT_VARIABLE, "status 503", "status 409"):
        assert word in record["written_by"], word
    for name in ("a_segment_the_record_names_is_gone", "the_record_is_gone"):
        assert store.RECEIPT_WAIT_VARIABLE in record[name], name
    assert record["fixed_in_code"][
        "commit_records_asked_for_by_name_after_the_one_read_last"] == store.RECORDS_AHEAD
    assert "the %d after it" % store.RECORDS_AHEAD in record["the_record_is_gone"]
    assert "receipt says that it is published" in record["new_events"]


def test_the_receipts_are_the_ones_the_code_writes(monkeypatch):
    doc = DOC["receipts"]
    assert doc["object"].startswith(
        "<index>/%s<segment>.<size in bytes>.<identity of the index>" % receipt.PREFIX)
    assert receipt.name_of("abc", 12, UID) == "added.abc.12." + UID
    from trailgrep.ingest import runner

    assert sorted(doc["settings"]) == sorted([
        store.RECEIPTS_VARIABLE, chunk_engine.CHECK_VARIABLE, store.UNACKED_VARIABLE,
        store.RECEIPT_WAIT_VARIABLE, runner.RESOLVE_VARIABLE])
    assert doc["settings"][store.RECEIPTS_VARIABLE]["default"] == "on"
    code = "from trailgrep.engine.chunk import store as s; print(s.COMMITS())"
    assert started(code, {}) == [2]
    assert started(code, {store.RECEIPTS_VARIABLE: "0"}) == [1]
    assert '"commits\\": 1' in json.dumps(doc["an_index_without_receipts"])
    check = doc["settings"][chunk_engine.CHECK_VARIABLE]
    assert check["default_seconds"] == chunk_engine.DEFAULT_CHECK_SECONDS
    monkeypatch.delenv(chunk_engine.CHECK_VARIABLE, raising=False)
    for value, expected in (("0", check["range"][0]), ("86400", check["range"][1])):
        monkeypatch.setenv(chunk_engine.CHECK_VARIABLE, value)
        assert chunk_engine.ChunkEngine("unused-folder").check_seconds == expected
    fixed = doc["fixed_in_code"]
    assert fixed["a_segment_whose_upload_was_given_up_is_removed_after_seconds"] == \
        store.STALE_SECONDS
    assert fixed["a_reservation_nobody_published_is_cancelled_after_seconds"] == \
        store.STALE_SECONDS
    # A receipt says its state by its length, and the document gives the lengths.
    for state, held in (("bytes_of_a_reservation", receipt.PENDING),
                        ("bytes_of_a_void_receipt", receipt.VOID)):
        assert fixed[state] == len(held), state
        assert "%d bytes (%s and a newline)" % (len(held), held.decode().strip()) \
            in doc["object"], state
    assert "No content: the segment is published" in doc["object"]
    assert fixed["a_segment_without_a_receipt_is_counted_by_repair_after_seconds"] == \
        store.UNACKED_AFTER
    assert fixed["looks_at_an_index_before_a_search_says_it_cannot_tell"] == store.LOOKS
    assert "%d looks at most" % store.LOOKS in doc["a_receipt_the_listing_leaves_out"]
    # A search that finds a receipt after it has run takes its look again, so often.
    assert fixed["looks_at_an_index_before_a_search_that_found_a_receipt_afterwards_"
                 "says_it_is_not_whole"] == store.RECEIPT_LOOKS
    assert "%d looks for a late receipt at most" % store.RECEIPT_LOOKS \
        in doc["a_receipt_the_listing_leaves_out"]
    assert fixed["pauses_between_two_looks_at_the_index_seconds"] == [
        chunk_engine._CHECK_PAUSE, chunk_engine._CHECK_LONGEST]
    assert fixed["pauses_between_two_questions_of_the_ingest_runner_seconds"] == [
        runner._RESOLVE_PAUSE, runner._RESOLVE_LONGEST]
    assert fixed["pauses_before_a_reservation_is_looked_for_again_seconds"] == \
        list(remote.RESERVATION_READ_PAUSES)
    silent = DOC["failures"]["store_silent_when_ingest_checks_its_index_or_writes_a_receipt"]
    assert "unknown" in silent and runner.RESOLVE_VARIABLE in silent
    for name in ("upload_of_new_events_arrives_late", "settings_request_arrives_late",
                 "index_deleted_and_created_again_under_a_kept_listing",
                 "delete_request_of_an_index_arrives_late",
                 "receipt_taken_by_another_machine_before_its_answer_came"):
        assert DOC["failures"][name]
    assert store.UNACKED_VARIABLE in DOC["failures"][
        "receipt_lost_before_a_record_names_its_segment"]
    # How long a segment with no receipt of any kind is kept, and how long the runner
    # asks: the defaults and the ends of the ranges are the ones a process starts with.
    kept = doc["settings"][store.UNACKED_VARIABLE]
    assert kept["default_seconds"] == store.DEFAULT_UNACKED_SECONDS
    assert kept["range"][0] == store.STALE_SECONDS
    code = "from trailgrep.engine.chunk import store as s; print(int(s.UNACKED_SECONDS))"
    assert started(code, {}) == [kept["default_seconds"]]
    assert started(code, {store.UNACKED_VARIABLE: "1"}) == [kept["range"][0]]
    assert started(code, {store.UNACKED_VARIABLE: "1e12"}) == [kept["range"][1]]
    asks = doc["settings"][runner.RESOLVE_VARIABLE]
    assert asks["default_seconds"] == runner.DEFAULT_RESOLVE_SECONDS
    code = "from trailgrep.ingest import runner as r; print(int(r.RESOLVE_SECONDS))"
    assert started(code, {}) == [asks["default_seconds"]]
    assert started(code, {runner.RESOLVE_VARIABLE: "-5"}) == [asks["range"][0]]
    assert started(code, {runner.RESOLVE_VARIABLE: "1e9"}) == [asks["range"][1]]
    for word in ("--unacknowledged adopt", "--unacknowledged drop", store.UNACKED_VARIABLE):
        assert word in doc["a_segment_with_neither_a_receipt_nor_a_void_one"], word
    assert runner.RESOLVE_VARIABLE in doc["an_ingest_call_that_does_not_know"]
    # How long a file that a listing does not show is looked for: the default and the
    # ends of the range are the ones a process starts with, and so are the pauses.
    waits = doc["settings"][store.RECEIPT_WAIT_VARIABLE]
    assert waits["default_seconds"] == store.DEFAULT_RECEIPT_WAIT_SECONDS
    assert waits["range"][1] == store.RECEIPT_WAIT_MOST
    code = ("from trailgrep.engine.chunk import store as s; "
            "print(int(round(s.RECEIPT_WAIT_SECONDS * %d)))" % MILLISECONDS)
    assert started(code, {}) == [waits["default_seconds"] * MILLISECONDS]
    assert started(code, {store.RECEIPT_WAIT_VARIABLE: "soon"}) == \
        [waits["default_seconds"] * MILLISECONDS]
    assert started(code, {store.RECEIPT_WAIT_VARIABLE: "-5"}) == \
        [waits["range"][0] * MILLISECONDS]
    assert started(code, {store.RECEIPT_WAIT_VARIABLE: "1e9"}) == \
        [waits["range"][1] * MILLISECONDS]
    pauses = [store.RECEIPT_FIRST_PAUSE, store.RECEIPT_LONGEST_PAUSE]
    assert fixed["pauses_between_two_looks_for_what_a_listing_does_not_show_seconds"] == pauses
    assert "from %g ms to %g ms" % tuple(pause * MILLISECONDS for pause in pauses) \
        in waits["meaning"]
    assert store.RECEIPT_WAIT_VARIABLE in doc["a_receipt_request_without_an_answer"]
    # The writer of the built-in indexes holds what the engine cannot tell of.
    from trailgrep.sysindex import writer as sysindex_writer
    assert "%s (%d)" % (sysindex_writer.UNSURE_VARIABLE,
                        sysindex_writer.DEFAULT_UNSURE_SECONDS) \
        in doc["an_ingest_call_that_does_not_know"]


def test_the_proof_of_a_cancelled_publication_is_where_the_document_says():
    """What the document says of a void receipt, against the names and the numbers of
    the code. What it says happens is in the test after this one."""
    doc = DOC["receipts"]
    told = doc["a_void_receipt"]
    assert "for as long as the index is" in told
    assert "<index>/%s.<identity of the index>" % receipt.VOIDED in told
    assert receipt.voided_name(UID) == "%s.%s" % (receipt.VOIDED, UID)
    # It is put away at the age a segment without a receipt is kept to: that age has no
    # setting of its own, and the document names none and no age at which it is removed.
    assert store.UNACKED_VARIABLE in told
    assert store.VOID_SECONDS == store.UNACKED_SECONDS
    assert "VOID_SECONDS" not in json.dumps(DOC)
    assert "a_void_receipt_is_removed_after_seconds" not in doc["fixed_in_code"]
    assert "put away" in doc["settings"][store.UNACKED_VARIABLE]["meaning"]
    assert "the void receipt stays" in doc["a_segment_without_a_receipt"]
    assert "void receipt stays" in DOC["failures"]["upload_of_new_events_arrives_late"]
    for name in ("upload_of_new_events_arrives_late",
                 "writer_stopped_between_its_reservation_and_its_receipt",
                 "job_asks_about_a_cancelled_publication_long_after"):
        assert "a_void_receipt under receipts" in DOC["failures"][name], name
    # A name in the record takes its length and one byte. The longest is that of a
    # segment whose size has ten digits, in an index with an identity.
    longest = receipt.name_of(segment.new_segment_id(), TEN_GB - 1, os.urandom(8).hex())
    most = len(receipt.voided_lines([longest], b"\n"))
    assert most == len(longest) + 1
    assert doc["fixed_in_code"][
        "most_bytes_of_one_name_in_the_record_of_cancelled_publications"] == most
    assert "%d bytes at most for a segment of less than 10 GB" % most in told
    assert "at most %d MB" % most in told
    assert "kept for as long as the index" in " ".join(
        DOC["failure_handling_you_can_set"]["not_settable"])


@pytest.mark.parametrize("bucket", [False, True])
def test_a_cancelled_publication_is_told_so_at_any_age_as_the_document_says(tmp_path, bucket):
    """`receipts.a_void_receipt`, done: the void receipt of a cancelled publication
    stays, an old one is put away into the one record of the index and removed only
    then, whoever asks is told "not stored" before and after, and the record goes with
    the index."""

    class Stopped(BaseException):
        """The writer is gone: nothing after this line of it runs."""

    keeper = engine_at(tmp_path, bucket, "keeper")
    keeper.create_index("t")
    saved = []

    def stop(token, before, rejected):
        saved.append(token)
        raise Stopped()

    writer = engine_at(tmp_path, bucket, "writer")
    with writer.checkpoint_publication(stop), pytest.raises(Stopped):
        writer.ingest("t", [event(1)])
    token, = saved
    # A reservation, and its segment beside it. Whoever asks cancels it.
    assert list(stored(tmp_path, receipt.PREFIX).values()) == [receipt.PENDING]
    assert keeper.resolve("t", token) is False
    (name, held), = stored(tmp_path, receipt.PREFIX).items()
    assert held == receipt.VOID
    assert name == receipt.name_of(token["segment"], token["size"], token["uid"])
    # The segment goes once it is an hour old. The void receipt stays.
    swept_after(tmp_path, keeper, store.STALE_SECONDS + store.UNACKED_AFTER)
    assert not stored(tmp_path, token["segment"])
    assert stored(tmp_path, receipt.PREFIX) == {name: receipt.VOID}
    assert not stored(tmp_path, receipt.VOIDED)
    assert engine_at(tmp_path, bucket, "asks-early").resolve("t", token) is False
    # Older than a segment without a receipt is kept: it is put away.
    swept_after(tmp_path, keeper, store.VOID_SECONDS + store.STALE_SECONDS)
    assert not stored(tmp_path, receipt.PREFIX)
    (record, names), = stored(tmp_path, receipt.VOIDED).items()
    assert record == receipt.voided_name(token["uid"])
    assert names == b"\n" + name.encode("ascii") + b"\n"
    assert engine_at(tmp_path, bucket, "asks-late").resolve("t", token) is False
    # No search reads the cancelled publication, and none is told of a gap.
    found = keeper.search(["t"], {"size": 10, "track_total_hits": True,
                                  "query": {"match_all": {}}})
    assert found["hits"]["total"] == {"value": 0, "relation": "eq"}
    assert not found.get("partial")
    keeper.delete_index("t")
    assert not stored(tmp_path, receipt.VOIDED)


def test_a_search_says_so_when_a_receipt_is_lost_as_the_document_says(tmp_path, monkeypatch):
    """`failures.receipt_lost_before_a_record_names_its_segment`: the document once
    said "no search says so"."""
    from trailgrep.server import admission
    from trailgrep.server.config import SETTINGS

    told = DOC["failures"]["receipt_lost_before_a_record_names_its_segment"]
    allowed = "search_allow_partial_results"
    assert "TRAILGREP_" + allowed.upper() in told and SETTINGS[allowed][1] is False
    for word in ("partial", "unacknowledged", "a lower bound", "status 503",
                 "incomplete_index", "`trailgrep engine verify`", "status 1",
                 store.UNACKED_VARIABLE, "--unacknowledged adopt"):
        assert word in told, word
    assert "no search says so" not in json.dumps(DOC)
    engine = engine_at(tmp_path, False, "cache")
    engine.create_index("t")
    # No commit record comes to name the segment: its receipt is all that makes it
    # part of the index.
    monkeypatch.setattr(engine, "_maintain", lambda *args, **kwargs: None)
    engine.ingest("t", [event(1)])
    (name, held), = stored(tmp_path, receipt.PREFIX).items()
    assert held == b""
    body = {"size": 10, "track_total_hits": True, "query": {"match_all": {}}}
    whole = engine.search(["t"], body)
    assert whole["hits"]["total"] == {"value": 1, "relation": "eq"}
    assert not whole.get("partial") and engine.verify_index("t")["unresolved"] == 0
    for path in (tmp_path / "data").rglob(name):
        path.unlink()
    found = engine.search(["t"], body)
    assert found["hits"]["hits"] == []
    assert found["partial"] is True and found["unacknowledged"] is True
    assert found["hits"]["total"]["relation"] == "gte"
    assert admission.outcome({"unacknowledged": found["unacknowledged"]}) == "integrity"
    assert engine.verify_index("t")["unresolved"] == 1
    # `repair` counts it once it is older than two minutes, and can take it in.
    then = time.time() - store.UNACKED_AFTER - store.UNACKED_AFTER
    for path in (tmp_path / "data").rglob("*"):
        if path.is_file():
            os.utime(str(path), (then, then))
    assert len(engine.repair("t")["unacknowledged"]) == 1
    assert engine.repair("t", unacknowledged=store.ADOPT)["unacknowledged_action"] == \
        store.ADOPT
    assert engine.search(["t"], body)["hits"]["total"] == {"value": 1, "relation": "eq"}


def test_the_requests_of_an_ingest_call_are_the_ones_the_document_counts(tmp_path, monkeypatch):
    """`receipts.costs`: what a receipt costs in a bucket, counted against the stand-in
    with and without receipts, without the tidying that follows a call."""
    doc = DOC["receipts"]
    counted = doc["fixed_in_code"]["requests_of_an_ingest_call_of_one_segment_in_a_bucket"]
    counters = {"writes": "puts", "reads": "gets", "listings": "lists"}
    first, second = event(0), event(1)
    for receipts, row in ((True, "with_receipts"), (False, "without_receipts")):
        monkeypatch.setattr(store, "RECEIPTS", receipts)
        engine = engine_at(tmp_path / row, True, "cache")
        engine.create_index("t")
        assert store.by_receipt(engine._folder("t").meta()) is receipts
        monkeypatch.setattr(engine, "_maintain", lambda *args, **kwargs: None)
        engine.ingest("t", [first])
        before = engine.bucket.stats()
        engine.ingest("t", [second])
        after = engine.bucket.stats()
        assert dict((name, after[counter] - before[counter])
                    for name, counter in counters.items()) == counted[row], row
        assert after["deletes"] == before["deletes"], row
        # One receipt for each of the two segments, or none at all.
        assert len(stored(tmp_path / row, receipt.PREFIX)) == \
            (len([first, second]) if receipts else 0), row
    more = dict((name, counted["with_receipts"][name] - counted["without_receipts"][name])
                for name in counters)
    assert more == {"writes": 2, "reads": 1, "listings": 0}
    assert "two small writes and one read more for each segment" in doc["costs"]
    assert "%d writes and %d read with receipts and %d write and no read without" % (
        counted["with_receipts"]["writes"], counted["with_receipts"]["reads"],
        counted["without_receipts"]["writes"]) in doc["costs"]
    assert "both made %d listings" % counted["with_receipts"]["listings"] in doc["costs"]
    assert "two writes and one read less" in \
        doc["settings"][store.RECEIPTS_VARIABLE]["meaning"]


def test_no_such_file_is_asked_again_as_the_document_says(monkeypatch):
    """`index_settings.read` and its two settings: the defaults and the ends of the
    ranges are the ones a process starts with, and a look is what the document says."""
    doc = DOC["index_settings"]
    assert sorted(doc["settings"]) == sorted([store.SETTINGS_LOOKS_VARIABLE,
                                              store.SETTINGS_PAUSE_VARIABLE])
    looks = doc["settings"][store.SETTINGS_LOOKS_VARIABLE]
    assert looks["default"] == store.DEFAULT_SETTINGS_LOOKS
    code = "from trailgrep.engine.chunk import store as s; print(s.SETTINGS_LOOKS)"
    assert started(code, {}) == [looks["default"]]
    assert started(code, {store.SETTINGS_LOOKS_VARIABLE: "-5"}) == [looks["range"][0]]
    assert started(code, {store.SETTINGS_LOOKS_VARIABLE: "1000"}) == [looks["range"][1]]
    assert started(code, {store.SETTINGS_LOOKS_VARIABLE: "2.5"}) == [looks["default"]]
    assert "Not a whole number: %d" % looks["default"] in looks["meaning"]
    pause = doc["settings"][store.SETTINGS_PAUSE_VARIABLE]
    assert pause["default_seconds"] == store.DEFAULT_SETTINGS_PAUSE
    code = ("from trailgrep.engine.chunk import store as s; "
            "print(int(round(s.SETTINGS_PAUSE * %d)))" % MILLISECONDS)
    assert started(code, {}) == [round(pause["default_seconds"] * MILLISECONDS)]
    assert started(code, {store.SETTINGS_PAUSE_VARIABLE: "soon"}) == \
        [round(pause["default_seconds"] * MILLISECONDS)]
    assert started(code, {store.SETTINGS_PAUSE_VARIABLE: "-1"}) == \
        [pause["range"][0] * MILLISECONDS]
    assert started(code, {store.SETTINGS_PAUSE_VARIABLE: "99"}) == \
        [pause["range"][1] * MILLISECONDS]
    for name in (store.SETTINGS_LOOKS_VARIABLE, store.SETTINGS_PAUSE_VARIABLE):
        assert name in doc["read"], name
        assert name in DOC["failures"]["no_such_file_answered_for_something_that_is_there"]

    # "No such file", every time and in no listing: there is none, after as many looks
    # as the setting says and without a pause between them.
    asked: List[str] = []
    slept: List[float] = []
    monkeypatch.setattr(store, "SETTINGS_LOOKS", store.DEFAULT_SETTINGS_LOOKS)
    monkeypatch.setattr(store, "SETTINGS_PAUSE", store.DEFAULT_SETTINGS_PAUSE)
    monkeypatch.setattr(store.time, "sleep", slept.append)

    def gone(path: str) -> None:
        asked.append(path)
        raise FileNotFoundError(path)

    with pytest.raises(FileNotFoundError):
        store.asked("index.json", gone, "the settings cannot be read", lambda path: False)
    assert (len(asked), slept) == (store.SETTINGS_LOOKS, [])
    # "No such file" for settings a listing shows settles nothing: it is asked again
    # after the pause, once more than the setting says (the file may have been put in
    # its place between the last question and its listing), and then the call fails
    # without "not found".
    del asked[:]
    with pytest.raises(EngineError) as failed:
        store.asked("index.json", gone, "the settings cannot be read", lambda path: True)
    assert len(asked) == store.SETTINGS_LOOKS + 1
    assert slept == [store.SETTINGS_PAUSE] * store.SETTINGS_LOOKS
    assert failed.value.status is None
    assert "asked %d times" % (store.SETTINGS_LOOKS + 1) in str(failed.value)
    assert "nothing was changed" in str(failed.value)
    # An answer that comes is the answer, whatever was said before it.
    del asked[:]

    def late(path: str) -> str:
        asked.append(path)
        if len(asked) < store.SETTINGS_LOOKS:
            raise OSError("not now")
        return "settings"

    assert store.asked("index.json", late, "the settings cannot be read") == "settings"
    assert len(asked) == store.SETTINGS_LOOKS


def test_the_failures_this_round_added_name_what_the_code_reads():
    failures = DOC["failures"]
    late = failures["listing_leaves_out_a_file_that_is_stored"]
    assert store.RECEIPT_WAIT_VARIABLE in late
    wrong = failures["no_such_file_answered_for_something_that_is_there"]
    assert store.RECEIPT_WAIT_VARIABLE in wrong and "status 503" in wrong
    silent = failures["store_silent_when_ingest_checks_its_index_or_writes_a_receipt"]
    assert "sends the events again and stores them twice" not in silent
    assert "written down" in silent
    for name in ("writer_stopped_between_its_reservation_and_its_receipt",
                 "job_asks_about_a_cancelled_publication_long_after",
                 "two_creators_of_one_index_at_the_same_moment"):
        assert failures[name], name
    # Where the document sends the reader, there is something to read.
    for section, name in (("receipts", "a_void_receipt"),
                          ("receipts", "a_receipt_the_listing_leaves_out"),
                          ("receipts", "an_ingest_call_that_does_not_know"),
                          ("receipts", "a_segment_with_neither_a_receipt_nor_a_void_one"),
                          ("commit_record", "a_segment_the_record_names_is_gone"),
                          ("commit_record", "the_record_is_gone"),
                          ("commit_record", "written_by"),
                          ("index_settings", "read"),
                          ("failures", "listing_leaves_out_a_file_that_is_stored"),
                          ("failures", "receipt_lost_before_a_record_names_its_segment")):
        assert DOC[section][name], name
    text = json.dumps([DOC[name] for name in ("commit_record", "receipts", "index_settings",
                                              "failures")])
    import re
    for name, section in re.findall(r"see ([a-z_0-9]+) under ([a-z_]+)", text):
        assert name in DOC[section], (name, section)


def test_the_settings_of_an_index_are_written_as_the_document_says():
    import trailgrep.objstore as objstore

    doc = DOC["index_settings"]
    assert doc["object"].startswith("<index>/%s" % store.META_FILE)
    mark = remote.gone_mark()
    assert remote.is_gone(mark) and len(mark) == remote.GONE_SIZE
    assert "%d bytes" % remote.GONE_SIZE in doc["a_deleted_index"]
    assert remote.GONE.decode().strip() in doc["a_deleted_index"]
    assert "409" in doc["settings_changed_since_they_were_read"]
    for kind in (objstore.LocalStore, objstore.S3Store, objstore.GcsStore,
                 objstore.AzureBlobStore):
        assert callable(getattr(kind, "put_if_match")) and callable(getattr(kind, "read_tagged"))
    for word in ("If-Match", "generation"):
        assert word in doc["written"]


def test_the_footers_object_is_the_one_the_code_writes():
    footers = DOC["footers_object"]
    assert footers["object"].startswith("<index>/%s<count>-<crc32" % remote.FOOTERS_PREFIX)
    assert ">%s, " % remote.FOOTERS_SUFFIX in footers["object"]
    name = remote.footers_name(["b", "a"])
    assert name.startswith(remote.FOOTERS_PREFIX + "2-") and name.endswith(remote.FOOTERS_SUFFIX)
    assert len(name) == len(remote.FOOTERS_PREFIX) + len("2-") + 8 + len(remote.FOOTERS_SUFFIX)
    assert footers["fixed_in_code"]["fewest_segments_it_is_written_for"] == remote.FOOTERS_MIN
    assert "fewer than %d segments" % remote.FOOTERS_MIN in footers["not_there_for"][1]
    for name in (remote.TAIL_VARIABLE, remote.FOOTERS_SEGMENTS_VARIABLE):
        assert name in footers["holds"], name
    assert remote.REQUEST_BYTES_VARIABLE in footers["read_by"]
    assert remote.FOOTERS_SECONDS_VARIABLE in footers["written_by"]
    assert remote.CACHE_BYTES_VARIABLE in footers["not_read_or_written_by"]


def test_the_summaries_say_what_the_code_does():
    threads = DOC["processes_and_threads"]
    assert threads["bucket_fetch_threads_per_process"] == remote.DEFAULT_FETCH_THREADS
    assert remote.FETCH_THREADS_VARIABLE in threads["bucket_reads"]
    assert "64" in threads["server"] and remotefan._MAX_THREADS == 64
    assert threads["node_workers_at_most"] == node.MAX_WORKERS
    assert threads["server_workers_at_most_when_not_set"] == fanout.MAX_WORKERS
    assert "at most %d" % fanout.MAX_WORKERS in threads["server"]
    for role, variable in (("writer_node", node.INGEST_WORKERS_VARIABLE),
                           ("reader_node", node.SEARCH_WORKERS_VARIABLE)):
        assert variable in threads[role] and "to %d" % node.MAX_WORKERS in threads[role]
    can_set = DOC["failure_handling_you_can_set"]
    writers = options_of("node", "ingest")
    assert "--lease-seconds (writers, %d)" % writers["--lease-seconds"].default in can_set
    assert "--batch-events (writers, %d)" % writers["--batch-events"].default in can_set
    assert "TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT (server, %d s)" % remotefan.DEFAULT_TIMEOUT \
        in can_set
    for variable, seconds in ((remotefan.CONNECT_VARIABLE, remotefan.DEFAULT_CONNECT),
                              (remotefan.PROBE_VARIABLE, remotefan.DEFAULT_PROBE),
                              (remotefan.HEDGE_VARIABLE, remotefan.DEFAULT_HEDGE)):
        assert "%s (server, %d s)" % (variable, seconds) in can_set
    # What every machine that reads or writes an index does about a listing or an
    # answer that is not the truth of the moment.
    everywhere = "server, readers and writers"
    assert "%s (%s, %g s)" % (store.RECEIPT_WAIT_VARIABLE, everywhere,
                              store.DEFAULT_RECEIPT_WAIT_SECONDS) in can_set
    assert "%s (%s, %d)" % (store.SETTINGS_LOOKS_VARIABLE, everywhere,
                            store.DEFAULT_SETTINGS_LOOKS) in can_set
    assert "%s (%s, %g s)" % (store.SETTINGS_PAUSE_VARIABLE, everywhere,
                              store.DEFAULT_SETTINGS_PAUSE) in can_set
    fixed = " ".join(can_set["not_settable"])
    assert "after %d s" % store.STALE_SECONDS in fixed
    assert "every %d s" % ingestnode.RETRY_SECONDS in fixed
    assert "after %d failures" % ingestnode.MAX_FAILURES in fixed
    assert "%d attempts" % ingestnode.MAX_ATTEMPTS in fixed
    assert "merge lease %d s" % remote.LEASE_SECONDS in fixed
    assert "within %d s" % lease.MARGIN_SECONDS in fixed


def test_the_sizes_it_recommends_are_the_defaults_of_the_code():
    sizing = DOC["sizing"]
    assert sizing["events_in_a_chunk"]["set_to"] == maintain.DEFAULT_CHUNK_ROWS
    assert sizing["chunks_in_a_segment"]["set_to"].startswith(
        "%d (default" % maintain.DEFAULT_MAX_SEGMENT_CHUNKS)
    assert "%s %d " % (tokenindex.SLICE_VARIABLE, tokenindex.DEFAULT_SLICE_PAIRS) in \
        sizing["word_index_in_slices"]["set_to"]
    footers = sizing["footers_object"]["set_to"]
    assert "%s %d " % (remote.FOOTERS_SEGMENTS_VARIABLE, remote.DEFAULT_FOOTERS_SEGMENTS) \
        in footers
    assert "%s %d " % (remote.FOOTERS_SECONDS_VARIABLE, remote.DEFAULT_FOOTERS_SECONDS) \
        in footers
    workers = sizing["worker_processes_per_node"]["set_to"]
    assert "at most %d" % node.MAX_WORKERS in workers
    for variable in (node.SEARCH_WORKERS_VARIABLE, node.INGEST_WORKERS_VARIABLE):
        assert variable in workers, variable
    asked = sizing["bucket_requests_of_one_search_on_an_empty_cache"]
    assert "%d KiB" % (remote.DEFAULT_TAIL_BYTES >> 10) in asked["footers"]
    assert "%d MiB" % (remote.DEFAULT_RUN_BYTES >> 20) in asked["chunks"]


def test_what_the_owner_decided_is_built_and_the_run_in_containers_was_made():
    sizing = DOC["sizing"]
    decided = sizing["decided_by_the_owner_on_2026_12_26"]
    assert len(decided) == 6 and sizing["waits_for_the_owner"] == []
    assert not [item for item in decided if item["state"].startswith("not run")]
    assert sizing["decided_and_not_done"] == []
    run = [item for item in decided if "containers" in item["choice"]]
    assert len(run) == 1 and run[0]["state"].startswith("run on 26 December 2026")
    assert "bench/results/chunk-engine-containers.json" in run[0]["state"]
    assert os.path.isfile(os.path.join(ROOT, "bench", "results",
                                       "chunk-engine-containers.json"))
    # What the run left open is said, not hidden.
    assert "not found" in run[0]["state"] and "twice" in run[0]["state"]
    assert any("containers" in item for item in sizing["not_done_and_not_decided"])
    states = " ".join(item["state"] for item in decided)
    for name in (node.SEARCH_WORKERS_VARIABLE, node.INGEST_WORKERS_VARIABLE,
                 maintain.ROWS_VARIABLE, maintain.MERGE_AT_VARIABLE,
                 DOC["writers"]["rewrite_what_is_there"]["command"]):
        assert name in states, name


def test_the_variables_it_names_are_read_by_the_code():
    text = json.dumps(DOC)
    src = os.path.join(ROOT, "src", "trailgrep")
    code = []
    for folder, _, names in os.walk(src):
        for name in names:
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    code.append(handle.read())
    code = "\n".join(code)
    import re
    # The server derives environment names from its typed setting registry.
    from trailgrep.server.config import SETTINGS
    server_names = {"TRAILGREP_" + key.upper() for key in SETTINGS}
    for name in sorted(set(re.findall(r"TRAILGREP_[A-Z0-9_]+", text))):
        short = name[len("TRAILGREP_S3_"):] if name.startswith("TRAILGREP_S3_") else None
        assert name in server_names or name in code or (short and '"%s"' % short in code), name



def test_reader_admission_limits_match_the_published_defaults_and_ranges(monkeypatch):
    from trailgrep.cluster.readerpool import ReaderPool

    settings = DOC["readers"]["settings"]
    fields = {"MAX_INFLIGHT": "capacity", "QUEUE_SIZE": "queue_capacity",
              "QUEUE_TIMEOUT_MS": "queue_seconds", "MAX_INFLIGHT_BYTES": "byte_capacity",
              "TASK_TIMEOUT_SECONDS": "timeout"}
    for short in fields:
        monkeypatch.delenv("TRAILGREP_READER_" + short, raising=False)
    defaults = ReaderPool()
    for short, field in fields.items():
        variable = "TRAILGREP_READER_" + short
        low, high = settings[variable]["range"]
        scale = 1000 if short == "QUEUE_TIMEOUT_MS" else 1
        assert getattr(defaults, field) == settings[variable]["default"] / scale
        for bound in (low, high):
            monkeypatch.setenv(variable, str(bound))
            assert getattr(ReaderPool(), field) == bound / scale
        for invalid in (low - 1, high + 1):
            monkeypatch.setenv(variable, str(invalid))
            with pytest.raises(ValueError, match=variable):
                ReaderPool()
        monkeypatch.delenv(variable)


def test_server_admission_settings_follow_real_defaults_and_acceptance_ranges():
    from trailgrep.server.config import ConfigError, load_config

    settings = DOC["server"]["settings"]
    defaults = load_config({})
    names = [name for name in settings if name.startswith("TRAILGREP_SEARCH_")]
    assert len(names) >= 8
    for name in names:
        key = name[len("TRAILGREP_"):].lower()
        row = settings[name]
        assert row["default"] == defaults[key]
        if "range" in row:
            low, high = row["range"]
            assert load_config({name: str(low)})[key] == low
            with pytest.raises(ConfigError):
                load_config({name: str(low - 1)})
            if high is not None:
                assert load_config({name: str(high)})[key] == high
                with pytest.raises(ConfigError):
                    load_config({name: str(high + 1)})
        elif "exclusive_min" in row:
            with pytest.raises(ConfigError):
                load_config({name: str(row["exclusive_min"])})


def test_pressure_storage_and_writer_controls_match_documented_limits(monkeypatch):
    from trailgrep.aws import capacity
    from trailgrep.cluster import telemetry, writerlimits

    shared = DOC["shared_by_every_machine"]
    writers = DOC["writers"]["worker_processes"]

    def storage(key):
        # These limits are cached per process. Do not retain overridden test settings.
        capacity.limits.cache_clear()
        try:
            return capacity.limits()[key]
        finally:
            capacity.limits.cache_clear()

    readers = {
        "TRAILGREP_PRESSURE_MEMORY_PERCENT": lambda: round(telemetry._Pressure().memory * 100),
        "TRAILGREP_PRESSURE_CPU_PERCENT": lambda: round(telemetry._Pressure().periods * 100),
        "TRAILGREP_PRESSURE_CPU_LOST_MS": lambda: telemetry._Pressure().lost // 1000,
        "TRAILGREP_PRESSURE_CPU_SECONDS": lambda: telemetry._Pressure().duration,
        "TRAILGREP_STORAGE_MAX_READS": lambda: storage("reads"),
        "TRAILGREP_STORAGE_MAX_WRITES": lambda: storage("writes"),
        "TRAILGREP_STORAGE_MAX_CONTROL": lambda: storage("control"),
        writerlimits.MAX_INPUT: lambda: writerlimits.batch_limit(1, 1 << 52),
        writerlimits.MIN_FREE: writerlimits.reserve,
        writerlimits.STALL: writerlimits.stall_seconds,
        "TRAILGREP_INGEST_PRESSURE_WAIT_SECONDS": writerlimits.pressure_wait,
        writerlimits.MERGE_MEMORY: writerlimits.merge_factor,
    }
    for name in readers:
        monkeypatch.delenv(name, raising=False)
    for name, read in readers.items():
        entry = (shared if name in shared else writers)[name]
        assert read() == entry["default"], name
        low, high = entry["range"]
        for value in (low, high):
            monkeypatch.setenv(name, str(value))
            assert read() == value, name
        for value in (low - 1, high + 1):
            monkeypatch.setenv(name, str(value))
            with pytest.raises(ValueError, match=name):
                read()
        monkeypatch.delenv(name)
