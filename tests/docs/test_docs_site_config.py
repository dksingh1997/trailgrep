"""Every configuration name the covered pages print is one the server reads.

The source of truth is `src/trailgrep/server/config.py`: the `SETTINGS` table (a setting
`name` is read from `TRAILGREP_<NAME>` or from the configuration file), the three secrets,
and `TRAILGREP_CONFIG`, which names the file. The settings page is also checked against the
loader itself: its table, its example file and the error texts it quotes.
"""

import os
import re
from typing import List, Tuple

import pytest

import test_docs_site_common as common

from trailgrep.server import config

PAGE = "operations/configuration.md"
_VARIABLE = re.compile(r"\bTRAILGREP_[A-Z0-9]+(?:_[A-Z0-9]+)*\b")
# Variables read outside `server/config.py`, with the module that reads each.
READ_ELSEWHERE = {
    "TRAILGREP_STORAGE_MAX_CONTROL": "trailgrep/aws/capacity.py",
    "TRAILGREP_SYSTEM_SEARCH_MAX_CONCURRENT": "trailgrep/server/admission.py",
    "TRAILGREP_SYSTEM_SEARCH_TIMEOUT_SECONDS": "trailgrep/server/admission.py",
    "TRAILGREP_PRESSURE_MEMORY_PERCENT": "trailgrep/cluster/telemetry.py",
    "TRAILGREP_PRESSURE_CPU_PERCENT": "trailgrep/cluster/telemetry.py",
    "TRAILGREP_PRESSURE_CPU_LOST_MS": "trailgrep/cluster/telemetry.py",
    "TRAILGREP_PRESSURE_CPU_SECONDS": "trailgrep/cluster/telemetry.py",
    "TRAILGREP_INGEST_PRESSURE_WAIT_SECONDS": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_MERGE_FORCE_SEGMENTS": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_MERGE_MEMORY_FACTOR": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_CLUSTER_REQUIRE_TLS": "trailgrep/cluster/transport.py",
    "TRAILGREP_CLUSTER_TLS_CERT": "trailgrep/cluster/transport.py",
    "TRAILGREP_CLUSTER_TLS_KEY": "trailgrep/cluster/transport.py",
    "TRAILGREP_READER_MAX_INFLIGHT": "trailgrep/cluster/readerpool.py",
    "TRAILGREP_READER_MAX_INFLIGHT_BYTES": "trailgrep/cluster/readerpool.py",
    "TRAILGREP_READER_QUEUE_SIZE": "trailgrep/cluster/readerpool.py",
    "TRAILGREP_READER_QUEUE_TIMEOUT_MS": "trailgrep/cluster/readerpool.py",
    "TRAILGREP_READER_TASK_TIMEOUT_SECONDS": "trailgrep/cluster/readerpool.py",
    "TRAILGREP_NODE_METRICS_LISTEN": "trailgrep/cluster/telemetry.py",
    "TRAILGREP_INGEST_MIN_FREE_BYTES": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_INGEST_STALL_SECONDS": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_INGEST_OBJECT_RETRY_SECONDS": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_INGEST_OBJECT_RETRY_MAX_SECONDS": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_INGEST_WORKER_RESTART_WINDOW_SECONDS": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_INGEST_MAX_INFLIGHT_BYTES": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_STORAGE_MAX_READS": "trailgrep/aws/capacity.py",
    "TRAILGREP_STORAGE_MAX_WRITES": "trailgrep/aws/capacity.py",
    "TRAILGREP_COMPLIANCE_DIR": "trailgrep/compliance/packs.py",
    # The chunk engine's own switches: how many processes read chunks, and which of
    # its two file formats it writes. They change no answer, only speed and size.
    "TRAILGREP_CHUNK_SCAN_WORKERS": "trailgrep/engine/chunk/fanout.py",
    "TRAILGREP_CHUNK_SCAN_MIN_ROWS": "trailgrep/engine/chunk/fanout.py",
    # When a filter is checked against the rows its words leave and not value by value.
    "TRAILGREP_CHUNK_GROUP_VALUES": "trailgrep/engine/chunk/search.py",
    "TRAILGREP_CHUNK_REFERENCE": "trailgrep/engine/chunk/store.py",
    # Whether chunks are read by the library written in Rust, and where that library is.
    "TRAILGREP_CHUNK_NATIVE": "trailgrep/engine/chunk/native.py",
    "TRAILGREP_NATIVE_LIB": "trailgrep/engine/chunk/native.py",
    # Whether that library writes chunks as well, and on how many threads.
    "TRAILGREP_CHUNK_NATIVE_WRITE": "trailgrep/engine/chunk/native.py",
    "TRAILGREP_CHUNK_WRITE_THREADS": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CHUNK_WRITE_THREADS_AUTO": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CHUNK_WRITE_THREAD_BYTES": "trailgrep/engine/chunk/store.py",
    # Whether a worker of an ingest node tidies an index after its request answered.
    "TRAILGREP_CHUNK_BACKGROUND_MAINTENANCE": "trailgrep/engine/chunk/engine.py",
    # The two sizes of the chunk engine: events in a chunk, chunks in a merged segment.
    "TRAILGREP_CHUNK_ROWS": "trailgrep/engine/chunk/maintain.py",
    "TRAILGREP_CHUNK_COMPRESSION": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CHUNK_DEFLATE_WITHIN": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CHUNK_SEGMENT_CHUNKS": "trailgrep/engine/chunk/maintain.py",
    "TRAILGREP_CHUNK_MERGE_AT": "trailgrep/engine/chunk/maintain.py",
    # How large a slice of the word index is: what a search fetches for one word.
    "TRAILGREP_CHUNK_SLICE_KEYS": "trailgrep/engine/chunk/tokenindex.py",
    # The chunk engine with its indexes in a bucket: where it keeps what it has read,
    # how much of it, and how long replaced files and listings are kept.
    "TRAILGREP_CHUNK_CACHE_DIR": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_CACHE_BYTES": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_CACHE_MIN_FREE_BYTES": "trailgrep/engine/chunk/remote.py",
    # What a search node keeps in memory of the replies it gave.
    "TRAILGREP_CHUNK_REPLY_CACHE_BYTES": "trailgrep/cluster/searchnode.py",
    "TRAILGREP_CHUNK_GRACE_SECONDS": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_LIST_SECONDS": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_AS_BUCKET": "trailgrep/engine/chunk/remote.py",
    # How soon the commit record of an index names a segment of new events.
    "TRAILGREP_CHUNK_SEAL_SECONDS": "trailgrep/engine/chunk/store.py",
    # Whether a new index gets a receipt for each segment of new events, and how long
    # an ingest call asks whether its index is still the one it wrote for.
    "TRAILGREP_CHUNK_RECEIPTS": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CHUNK_CHECK_SECONDS": "trailgrep/engine/chunk/engine.py",
    # How long a segment of new events that has no receipt of any kind is kept, and
    # how long the ingest runner asks the engine what became of a batch.
    "TRAILGREP_CHUNK_UNACKED_SECONDS": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_INGEST_RESOLVE_SECONDS": "trailgrep/ingest/runner.py",
    # How the chunk engine reads a bucket: how much of the end of a segment, how many
    # requests at a time and how large, what a request counts as, and the object that
    # holds the footers of the segments of an index.
    "TRAILGREP_CHUNK_TAIL_BYTES": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_RUN_GAP_BYTES": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_RUN_BYTES": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_FETCH_THREADS": "trailgrep/engine/chunk/remote.py",
    # Connections to the store that are kept for the next request, and for how long.
    "TRAILGREP_BUCKET_IDLE_CONNECTIONS": "trailgrep/aws/pool.py",
    "TRAILGREP_BUCKET_IDLE_SECONDS": "trailgrep/aws/pool.py",
    "TRAILGREP_BUCKET_CONNECTION_SECONDS": "trailgrep/aws/pool.py",
    # How often a request to a bucket is sent, and how long a client waits in between.
    "TRAILGREP_BUCKET_ATTEMPTS": "trailgrep/aws/retries.py",
    "TRAILGREP_BUCKET_RETRY_SECONDS": "trailgrep/aws/retries.py",
    "TRAILGREP_BUCKET_RETRY_MAX_SECONDS": "trailgrep/aws/retries.py",
    "TRAILGREP_BUCKET_REQUEST_SECONDS": "trailgrep/aws/retries.py",
    "TRAILGREP_BUCKET_BODY_RESUMES": "trailgrep/aws/retries.py",
    "TRAILGREP_CHUNK_REQUEST_BYTES": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_FOOTERS_SECONDS": "trailgrep/engine/chunk/remote.py",
    "TRAILGREP_CHUNK_FOOTERS_SEGMENTS": "trailgrep/engine/chunk/remote.py",
    # Search nodes: which nodes the server hands the chunks of a search to, how long
    # it waits for one, and the key every node of a deployment signs with.
    "TRAILGREP_CHUNK_SEARCH_NODES": "trailgrep/cluster/__init__.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_TIMEOUT": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_CONNECT_TIMEOUT": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_PROBE_SECONDS": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CHUNK_SEARCH_NODE_HEDGE_SECONDS": "trailgrep/cluster/remotefan.py",
    "TRAILGREP_CLUSTER_KEY": "trailgrep/cluster/__init__.py",
    # The worker processes of an ingest node, when `--workers` is not given.
    "TRAILGREP_INGEST_WORKERS": "trailgrep/cli/commands/node.py",
    # How often an ingest node starts a worker process again that was killed.
    "TRAILGREP_INGEST_WORKER_RESTARTS": "trailgrep/cluster/ingestnode.py",
    # Whether a node asks the index about a part it has nothing written down about,
    # and how many file names one such question holds.
    "TRAILGREP_INGEST_CHECK_INDEX": "trailgrep/cluster/writerlimits.py",
    "TRAILGREP_INGEST_CHECK_FILES": "trailgrep/cluster/writerlimits.py",
    # Whether an ingest node takes files whatever their names, when `--all-files` is
    # not given.
    "TRAILGREP_INGEST_ALL_FILES": "trailgrep/cli/commands/node.py",
    # How an object store is reached belongs to the store, as a source's settings do.
    "TRAILGREP_S3_REGION": "trailgrep/objstore/__init__.py",
    "TRAILGREP_S3_ENDPOINT": "trailgrep/objstore/__init__.py",
    "TRAILGREP_S3_ADDRESSING_STYLE": "trailgrep/objstore/__init__.py",
    "TRAILGREP_GCS_HMAC_ACCESS_ID": "trailgrep/objstore/gcs.py",
    "TRAILGREP_GCS_HMAC_SECRET": "trailgrep/objstore/gcs.py",
    "TRAILGREP_AZURE_STORAGE_ACCOUNT": "trailgrep/objstore/azure.py",
    "TRAILGREP_AZURE_STORAGE_KEY": "trailgrep/objstore/azure.py",
    # Round seven. How long the things below wait, how often they look again and how
    # much they keep or read in one go, each read by the module that uses it.
    "TRAILGREP_AUDIT_OUTBOX_SCAN": "trailgrep/server/auditlog.py",
    "TRAILGREP_BACKUP_LEFTOVER_SECONDS": "trailgrep/server/backup.py",
    "TRAILGREP_CASES_METRICS_SCAN": "trailgrep/api/routes/cases.py",
    "TRAILGREP_CASES_SCOPE_SCAN": "trailgrep/api/routes/cases.py",
    "TRAILGREP_CASES_SUGGEST_SCAN": "trailgrep/cases/manager.py",
    "TRAILGREP_CASE_EVENTS_LATE_SECONDS": "trailgrep/server/casenotify.py",
    "TRAILGREP_CASE_EVENTS_RUN_SECONDS": "trailgrep/server/casenotify.py",
    "TRAILGREP_CHUNK_RECEIPT_WAIT_SECONDS": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CHUNK_SETTINGS_LOOKS": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CHUNK_SETTINGS_PAUSE": "trailgrep/engine/chunk/store.py",
    "TRAILGREP_CONNECTIONS_ARRIVING_SECONDS": "trailgrep/connections/unlisted.py",   # not printed in any docs page
    "TRAILGREP_CONNECTIONS_GONE_ATTEMPTS": "trailgrep/connections/runner.py",
    "TRAILGREP_CONNECTIONS_REFETCH_POLLS": "trailgrep/connections/runner.py",
    "TRAILGREP_CONNECTIONS_STOP_SECONDS": "trailgrep/connections/service.py",
    "TRAILGREP_CONNECTIONS_UNLISTED_SECONDS": "trailgrep/connections/unlisted.py",
    "TRAILGREP_DASHBOARD_CHART_ROWS": "trailgrep/dashboards/shape.py",
    "TRAILGREP_DASHBOARD_PANEL_EVENTS": "trailgrep/dashboards/runner.py",
    "TRAILGREP_DASHBOARD_VARIABLE_OPTIONS": "trailgrep/dashboards/runner.py",
    "TRAILGREP_DELETION_AUDIT_WAIT_SECONDS": "trailgrep/lifecycle/deletions.py",
    "TRAILGREP_DETECT_DELIVERY_CLAIM_SECONDS": "trailgrep/detect/delivery.py",
    "TRAILGREP_DETECT_DELIVERY_LOOK_SECONDS": "trailgrep/detect/delivery.py",
    "TRAILGREP_DETECT_DELIVERY_START_RETRY_SECONDS": "trailgrep/detect/delivery.py",
    "TRAILGREP_DETECT_RESOLVE_HOLD_SECONDS": "trailgrep/detect/delivery.py",
    "TRAILGREP_DETECT_RULE_EVENTS": "trailgrep/detect/evaluator.py",
    "TRAILGREP_DETECT_RULE_SCAN": "trailgrep/detect/evaluator.py",
    "TRAILGREP_DETECT_SCREEN_BUCKETS": "trailgrep/detect/screenplan.py",
    "TRAILGREP_DETECT_TEST_EVENTS": "trailgrep/detect/testing.py",
    "TRAILGREP_DETECT_TEST_TICKS": "trailgrep/detect/testing.py",
    "TRAILGREP_DETECT_WHOLE_KEEP": "trailgrep/detect/evaluator.py",
    "TRAILGREP_ENTITIES_RISK_ALERTS": "trailgrep/entities/risk.py",
    "TRAILGREP_ENTITIES_STORED_SCAN": "trailgrep/entities/manager.py",
    "TRAILGREP_HEALTH_CHECK_SECONDS": "trailgrep/health/checks.py",   # also in trailgrep/health/platform.py, trailgrep/health/probe.py
    "TRAILGREP_HEALTH_ENGINE_SECONDS": "trailgrep/cli/commands/engine.py",   # also in trailgrep/cli/context.py, trailgrep/health/checks.py
    "TRAILGREP_HEALTH_INDEXES_DESCRIBED": "trailgrep/health/checks.py",
    "TRAILGREP_HEALTH_WATCHDOG_RETRY_SECONDS": "trailgrep/health/platform.py",
    "TRAILGREP_HOME_ALERT_SCAN": "trailgrep/server/home.py",
    "TRAILGREP_HOME_OPEN_ALERT_SCAN": "trailgrep/server/home.py",
    "TRAILGREP_INDEX_GATE_WAIT_SECONDS": "trailgrep/lifecycle/holds.py",
    "TRAILGREP_INGEST_CLAIM_BEAT_SECONDS": "trailgrep/ingest/state.py",
    "TRAILGREP_INGEST_CLAIM_SECONDS": "trailgrep/cli/commands/collect.py",   # also in trailgrep/ingest/runner.py, trailgrep/ingest/state.py
    "TRAILGREP_INGEST_WORKER_KILL_SECONDS": "trailgrep/ingest/runner.py",
    "TRAILGREP_INTAKE_FLUSHER_RETRY_SECONDS": "trailgrep/intake/service.py",
    "TRAILGREP_INTAKE_LISTENER_RETRY_SECONDS": "trailgrep/intake/listeners.py",
    "TRAILGREP_JSON_MAX_DEPTH": "trailgrep/api/http.py",   # also in trailgrep/core/jsondepth.py, trailgrep/intake/otlp.py
    "TRAILGREP_KAFKA_METADATA_SECONDS": "trailgrep/streams/kafka.py",
    "TRAILGREP_LOOKUP_GATE_WAIT_SECONDS": "trailgrep/lookups/service.py",
    "TRAILGREP_LOOKUP_LOCK_WAIT_SECONDS": "trailgrep/enrich/tables.py",
    "TRAILGREP_LOOKUP_WRITER_SILENT_SECONDS": "trailgrep/enrich/tables.py",
    "TRAILGREP_MCP_ALERT_SCAN": "trailgrep/mcp/tools_alerts.py",
    "TRAILGREP_MCP_ALLOWED_HOSTS": "trailgrep/mcp/stdio.py",
    "TRAILGREP_MCP_CASE_SCAN": "trailgrep/mcp/tools_alerts.py",
    "TRAILGREP_MCP_FILTER_ROW_CHARS": "trailgrep/mcp/tools_search.py",
    "TRAILGREP_MCP_HTTP_FROM_ANYWHERE": "trailgrep/mcp/stdio.py",
    "TRAILGREP_MCP_NARROW_QUERIES": "trailgrep/mcp/tools_partial.py",
    "TRAILGREP_MCP_RULE_SCAN": "trailgrep/mcp/tools_rules.py",
    "TRAILGREP_METERING_SETTLE_SECONDS": "trailgrep/connections/metering.py",
    "TRAILGREP_PLAYBOOK_RUNS_SCOPE_SCAN": "trailgrep/api/routes/playbooks.py",
    "TRAILGREP_QUERY_JOB_BEAT_SECONDS": "trailgrep/queryapi/jobs.py",
    "TRAILGREP_QUERY_JOB_HOLDER_SILENT_SECONDS": "trailgrep/queryapi/jobs.py",
    "TRAILGREP_QUERY_JOB_STOP_SECONDS": "trailgrep/queryapi/jobs.py",
    "TRAILGREP_QUERY_JOB_STORE_PATIENCE_SECONDS": "trailgrep/queryapi/jobs.py",
    "TRAILGREP_READY_DATABASE_SECONDS": "trailgrep/api/routes/core.py",
    "TRAILGREP_READY_ENGINE_SECONDS": "trailgrep/api/routes/core.py",
    "TRAILGREP_RESPOND_HEARTBEAT_SECONDS": "trailgrep/respond/engine.py",
    "TRAILGREP_RESPOND_STALE_SECONDS": "trailgrep/respond/engine.py",
    "TRAILGREP_SCHEDULER_START_RETRY_SECONDS": "trailgrep/server/scheduler.py",
    "TRAILGREP_SCHEDULER_STOP_SECONDS": "trailgrep/server/scheduler.py",
    "TRAILGREP_STREAM_REREAD_FILES": "trailgrep/streams/connection.py",
    "TRAILGREP_SYSINDEX_FLUSH_SECONDS": "trailgrep/sysindex/writer.py",
    "TRAILGREP_SYSINDEX_INLINE_SECONDS": "trailgrep/sysindex/writer.py",
    "TRAILGREP_SYSINDEX_REQUEST_SECONDS": "trailgrep/sysindex/writer.py",
    "TRAILGREP_SYSINDEX_STOP_SECONDS": "trailgrep/sysindex/service.py",
    "TRAILGREP_SYSINDEX_UNSURE_SECONDS": "trailgrep/sysindex/writer.py",
}
# `env:NAME` in a destination or playbook names a variable the operator chooses: the
# value is read from the environment under that name, which need not be a setting.
_ENV_REFERENCE = "env:"


def known_variables() -> List[str]:
    names = ["TRAILGREP_" + name.upper() for name in config.SETTINGS]
    names += ["TRAILGREP_" + name.upper() for name in config._SECRET_NAMES]
    names.append("TRAILGREP_CONFIG")
    names.extend(READ_ELSEWHERE)
    return sorted(names)


def printed_variables(rel: str) -> List[Tuple[int, str]]:
    lines = common.read_lines(rel)
    _, start = common.front_matter(lines)
    found = []
    for index in range(start, len(lines)):
        for match in _VARIABLE.finditer(lines[index]):
            if lines[index][:match.start()].endswith(_ENV_REFERENCE):
                continue
            found.append((index + 1, match.group(0)))
    return found


def test_variables_read_elsewhere_are_read_there():
    for name, module in READ_ELSEWHERE.items():
        with open(os.path.join(common.SRC, module), encoding="utf-8") as handle:
            assert name in handle.read(), "%s is not read by %s" % (name, module)


def test_env_references_are_not_taken_for_settings(tmp_path, monkeypatch):
    page = tmp_path / "page.md"
    page.write_text("---\ntitle: t\n---\n\nSet `TRAILGREP_LISTEN`.\n\n"
                    "```yaml\ntoken: env:TRAILGREP_CHAT_TOKEN\n```\n", encoding="utf-8")
    monkeypatch.setattr(common, "SITE", str(tmp_path))
    assert [name for _, name in printed_variables("page.md")] == ["TRAILGREP_LISTEN"]


def _rows(rel: str, heading: str) -> List[List[str]]:
    """The cells of each body row of the first table under `## heading`."""
    lines = common.read_lines(rel)
    start = lines.index("## " + heading)
    rows = []
    for line in lines[start + 1:]:
        if line.startswith("## "):
            break
        if line.startswith("|") and not set(line) <= set("|- "):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows[1:]  # without the header row


def _plain(cell: str) -> str:
    return cell.strip().strip("`")


def _block_after(rel: str, marker: str, lang: str) -> str:
    """The first fenced block of `lang` after the prose line that contains `marker`."""
    lines = common.read_lines(rel)
    at = next(index + 1 for index, line in enumerate(lines) if marker in line)
    blocks, _ = common.walk(lines)
    return next(block.text for block in blocks if block.lang == lang and block.line > at)


def test_the_source_of_truth_has_the_shape_these_tests_read():
    assert len(config.SETTINGS) >= 16
    assert config._SECRET_NAMES == ("secret_key", "secret_key_old", "admin_api_key")
    for name, (kind, _, description) in config.SETTINGS.items():
        assert re.match(r"^[a-z][a-z0-9_]*$", name)
        assert kind and description


@pytest.mark.parametrize("rel", common.own_pages())
def test_printed_variables_exist(rel):
    known = set(known_variables())
    unknown = ["docs/site/%s:%d: %s is not read by src/trailgrep/server/config.py"
               % (rel, number, name)
               for number, name in printed_variables(rel) if name not in known]
    assert not unknown, "\n".join(unknown)


def test_the_pages_print_variables_at_all():
    found = set(name for rel in common.own_pages() for _, name in printed_variables(rel))
    assert len(found) >= 15, sorted(found)
    assert "TRAILGREP_SECRET_KEY" in found and "TRAILGREP_CONFIG" in found


def test_settings_table_lists_every_setting_with_its_default():
    rows = _rows(PAGE, "Settings")
    names = [_plain(row[0]) for row in rows]
    assert names == list(config.SETTINGS), (
        "the table and SETTINGS differ; missing %s, extra %s" % (
            sorted(set(config.SETTINGS) - set(names)), sorted(set(names) - set(config.SETTINGS))))
    for row in rows:
        name = _plain(row[0])
        kind, default, _ = config.SETTINGS[name]
        assert _plain(row[1]) == "TRAILGREP_" + name.upper()
        if default is None:
            assert not row[2].startswith("`%s`" % default)
            continue
        shown = str(default).lower() if isinstance(default, bool) else str(default)
        assert row[2].startswith("`%s`" % shown), (
            "%s: the page says %s, the code default is %s" % (name, row[2], shown))


def test_secrets_table_lists_every_secret():
    names = [_plain(row[0]) for row in _rows(PAGE, "Secrets")]
    assert names == ["TRAILGREP_" + name.upper() for name in config._SECRET_NAMES]


_UNITS = ["", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
_TEENS = ["ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen",
          "seventeen", "eighteen", "nineteen"]
_TENS = {2: "twenty", 3: "thirty", 4: "forty", 5: "fifty", 6: "sixty", 7: "seventy",
         8: "eighty", 9: "ninety"}


def count_word(count: int) -> str:
    """`count` in words, the way the page writes it: 20 is twenty, 32 is thirty-two."""
    assert 10 <= count <= 99, "this test spells the numbers from ten to ninety-nine"
    if count < 20:
        return _TEENS[count - 10]
    tens, units = divmod(count, 10)
    return _TENS[tens] + ("-" + _UNITS[units] if units else "")


def test_count_word_spells_the_numbers_the_page_can_need():
    assert [count_word(n) for n in (16, 20, 21, 32, 40, 99)] == [
        "sixteen", "twenty", "twenty-one", "thirty-two", "forty", "ninety-nine"]


def test_the_page_counts_its_settings_right():
    text = "\n".join(common.read_lines(PAGE))
    count = len(config.SETTINGS)
    wanted = "%s settings and three secrets" % count_word(count)
    assert wanted in text, "the server reads %d settings; %s must say %r" % (
        count, PAGE, wanted)


def test_derived_defaults_are_what_the_page_says(tmp_path):
    loaded = config.load_config(env={}, overrides={"data_dir": str(tmp_path)})
    assert loaded["public_url"] == "http://127.0.0.1:8280"
    assert loaded["objstore_url"] == "file://" + os.path.join(str(tmp_path), "objects")
    assert loaded["max_body_bytes"] == 32 * 1024 * 1024 == 33554432


def test_example_file_loads_and_the_environment_wins(tmp_path):
    text = _block_after(PAGE, "A configuration file for a server behind a TLS proxy", "yaml")
    path = tmp_path / "trailgrep.yaml"
    path.write_text(text + "\n", encoding="utf-8")
    loaded = config.load_config(env={"TRAILGREP_CONFIG": str(path)})
    assert loaded["listen"] == "0.0.0.0:8280"
    assert loaded["public_url"] == "https://trailgrep.example.com"
    assert loaded["trust_proxy"] is True
    assert loaded["query_max_scan"] == 500000
    assert loaded["workspace_name"] == "Example Security"
    assert loaded.secure is True
    both = config.load_config(env={"TRAILGREP_CONFIG": str(path),
                                   "TRAILGREP_QUERY_MAX_SCAN": "300000"})
    assert both["query_max_scan"] == 300000


def test_quoted_error_for_bad_values_is_what_the_loader_says():
    quoted = _block_after(PAGE, "the loader answered:", "text")
    with pytest.raises(config.ConfigError) as caught:
        config.load_config(env={"TRAILGREP_LISTEN": "8280", "TRAILGREP_TRUST_PROXY": "maybe",
                                "TRAILGREP_SECRET_KEY": "short"})
    assert str(caught.value) == quoted


def test_quoted_error_for_an_unknown_name_is_what_the_loader_says(tmp_path):
    quoted = _block_after(PAGE, "A file with `listn: x`", "text")
    path = tmp_path / "trailgrep.yaml"
    path.write_text("listn: x\nsecret_key: not-in-a-file-please\n", encoding="utf-8")
    with pytest.raises(config.ConfigError) as caught:
        config.load_config(env={"TRAILGREP_CONFIG": str(path)})
    assert str(caught.value).replace(str(path), "/etc/trailgrep/trailgrep.yaml") == quoted


def test_true_and_false_spellings_are_the_ones_the_page_lists():
    text = "\n".join(common.read_lines(PAGE))
    for word in config._TRUE + config._FALSE:
        assert "`%s`" % word in text, word


def test_file_settings_named_in_review_table_exist():
    for row in _rows(PAGE, "Settings to review before production"):
        for name in re.findall(r"`([a-z_]+)`", row[0]):
            assert name in config.SETTINGS, name


def test_secrets_are_refused_in_the_file_as_the_page_says(tmp_path):
    for name in config._SECRET_NAMES:
        path = tmp_path / ("%s.yaml" % name)
        path.write_text("%s: some-long-value-0123456789\n" % name, encoding="utf-8")
        with pytest.raises(config.ConfigError) as caught:
            config.load_config(env={"TRAILGREP_CONFIG": str(path)})
        assert "does not belong in the config file" in str(caught.value)
