"""What the service tick starts from the server's configuration.

Two things run without anyone calling the API:

Stream readers. Each entry of the `streams` setting (or of the YAML file named by
`streams_file` / `TRAILGREP_STREAMS_FILE`) is kept as a stream connection:

    streams:
      - name: Firewall stream            # the connection's name; identifies the entry
        source_type: custom:json         # default custom:json
        index: firewall                  # default: from the source type
        kind: kinesis                    # kinesis or kafka
        stream: firewall-logs
        region: us-east-1
        role_arn: arn:aws:iam::111122223333:role/trailgrep-stream-read
      - name: Audit topic
        kind: kafka
        bootstrap: kafka-1.example.com:9092
        topics: audit-logs
        mechanism: SCRAM-SHA-512
        username: trailgrep
        password_env: KAFKA_PASSWORD     # the secret stays in the environment

A connection is created for an entry that has none, and changed when the entry changes
(a new password included). It then runs on the tick like one made through the API, and
shows up in `GET /v1/connections` with `managed_by: "configuration"`. Removing an entry
does not delete the connection: delete it through the API, so that removing a line by
mistake cannot drop a reader's position.

Threat-intelligence feeds. The `threat_feeds` setting (`TRAILGREP_THREAT_FEEDS`) names the
feeds to keep fresh: `all` for the built-in ones, or a list of built-in names and feed
definitions. The feeds made through `/v1/threat-feeds` are kept in the stored setting of
the same name (`feeds.py`) and run beside them. Each feed is refreshed when its own
interval has passed (`trailgrep.enrich.threatintel.refresh_due`), into the lookup tables
that enrichment and queries read. A refresh that added indicators is told to the
detections service (`feed_refreshed(table, added)`), which then checks the past days
against them.

Nothing here raises: a bad entry or a failing feed is kept as a status (`status()`),
logged once, and tried again.
"""

from __future__ import annotations

import os
import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

from .drafts import join_config, split_config
from .errors import ConnectionsError

STREAMS_SECONDS = 60.0      # how often the stream entries are compared with the connections
FEEDS_SECONDS = 300.0       # how often the feeds are asked whether one is due
MANAGED_BY = "configuration"
_TOP = ("name", "source_type", "index", "retention_days", "expected_cadence", "interval",
        "transforms", "profile")
_ENV_SUFFIX = "_env"


def _setting(svc: Any, name: str, env: str) -> Any:
    config = getattr(svc.app, "config", None) or {}
    value = config.get(name)
    return value if value not in (None, "") else (os.environ.get(env) or None)


def _from_environment(values: Mapping[str, Any]) -> Dict[str, Any]:
    """`password_env: NAME` becomes `password: <the value of $NAME>`."""
    out: Dict[str, Any] = {}
    for name, value in values.items():
        if name.endswith(_ENV_SUFFIX) and isinstance(value, str):
            found = os.environ.get(value)
            if found is None:
                raise ValueError("the environment variable %s named by `%s` is not set"
                                 % (value, name))
            out[name[:-len(_ENV_SUFFIX)]] = found
        else:
            out[name] = value
    return out


def stream_definitions(svc: Any) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """`(entries, problem)`: the stream entries of the configuration, and what is wrong
    with the setting as a whole (a file that cannot be read, not a list), if anything."""
    found = (getattr(svc.app, "config", None) or {}).get("streams")
    path = None
    if found in (None, ""):
        path = _setting(svc, "streams_file", "TRAILGREP_STREAMS_FILE")
        if not path:
            return [], None
        try:
            with open(str(path), "r", encoding="utf-8") as handle:
                found = yaml.safe_load(handle)
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as err:
            return [], "The streams file %s cannot be read: %s." % (
                path, " ".join(str(err).split())[:200])
    if isinstance(found, dict):
        found = found.get("streams")
    if found is None:
        return [], None
    if not isinstance(found, list) or any(not isinstance(item, dict) for item in found):
        return [], ("The `streams` setting%s must be a list of entries, each with `name` "
                    "and `kind`." % (" in %s" % (path,) if path else "",))
    return [dict(item) for item in found], None


def _body(entry: Mapping[str, Any]) -> Dict[str, Any]:
    """A stream entry as the body `POST /v1/connections` takes."""
    name = entry.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("an entry needs `name`, the name of the connection it becomes")
    config = dict(entry.get("config") or {}) if isinstance(entry.get("config"), dict) else {}
    for key, value in entry.items():
        if key not in _TOP and key != "config":
            config[key] = value
    body: Dict[str, Any] = {"source_type": entry.get("source_type") or "custom:json",
                            "method": "stream", "name": name,
                            "config": _from_environment(config), "skip_checks": True}
    for key in _TOP[2:]:
        if entry.get(key) is not None:
            body[key] = entry[key]
    return body


class Configured(object):
    """Keeps the stream connections and the feeds of the configuration going."""

    def __init__(self, svc: Any):
        self.svc = svc
        self._next_streams = 0.0
        self._next_feeds = 0.0
        self._streams: Dict[str, Dict[str, Any]] = {}
        self._feeds: Dict[str, Dict[str, Any]] = {}
        self._problem: Optional[str] = None
        # What the last tick did: stream connections created or changed, feeds refreshed
        # (0 on a started service, which refreshes on another thread).
        self.last: Dict[str, int] = {"streams": 0, "feeds": 0}
        self._logged: set = set()
        self._refreshing = threading.Lock()

    def status(self) -> Dict[str, Any]:
        """`{"streams": [...], "feeds": [...], "problem"}`: one row per entry with its
        `status` (`running`, `invalid`, `conflict`; `fresh`, `failed`) and, when it is
        not well, the `error` in words."""
        return {"streams": [dict(row, name=name) for name, row in sorted(self._streams.items())],
                "feeds": [dict(row, name=name) for name, row in sorted(self._feeds.items())],
                "problem": self._problem}

    def _log_once(self, text: str) -> None:
        if text not in self._logged:
            self._logged.add(text)
            self.svc.app.log("connections: " + text)

    # -- streams -------------------------------------------------------------------------

    def ensure_streams(self) -> int:
        """Create or change the connection of every stream entry. Returns how many
        connections were created or changed."""
        svc = self.svc
        entries, self._problem = stream_definitions(svc)
        if self._problem:
            self._log_once(self._problem)
        seen: Dict[str, Dict[str, Any]] = {}
        changed = 0
        for number, entry in enumerate(entries):
            name = entry.get("name") if isinstance(entry.get("name"), str) else None
            label = name or "entry %d" % (number + 1,)
            if label in seen:
                seen[label] = {"status": "invalid", "error": "Two entries are named %s; "
                               "names identify entries, so each needs its own." % (label,)}
                continue
            try:
                row, did = self._ensure(entry)
            except ConnectionsError as err:
                row, did = {"status": "invalid", "error": err.message}, False
            except ValueError as err:
                row, did = {"status": "invalid",
                            "error": "The stream entry %s cannot be used: %s."
                                     % (label, err)}, False
            except Exception as err:  # noqa: BLE001 - one entry must not stop the others
                row, did = {"status": "invalid", "error": "%s: %s" % (
                    type(err).__name__, " ".join(str(err).split())[:200])}, False
            if row.get("error"):
                self._log_once("configured stream %s: %s" % (label, row["error"]))
            seen[label] = row
            changed += 1 if did else 0
        self._streams = seen
        return changed

    def _ensure(self, entry: Mapping[str, Any]) -> Tuple[Dict[str, Any], bool]:
        from . import manager
        svc, store = self.svc, self.svc.store
        body = _body(entry)
        record = store.get_by_unique("connections", body["name"])
        if record is None:
            made = manager.create(svc, body, None)
            store.patch("connections", made["id"], {"config": {"managed_by": MANAGED_BY}})
            return {"status": "running", "connection_id": made["id"], "error": None}, True
        if (record.body.get("config") or {}).get("managed_by") != MANAGED_BY:
            return {"status": "conflict", "connection_id": record.id,
                    "error": "A connection named %s already exists and was not made from "
                             "the configuration. Rename the stream entry, or delete that "
                             "connection." % (body["name"],)}, False
        for fixed in ("source_type", "index"):
            if body.get(fixed) is not None and body[fixed] != record.body.get(fixed):
                return {"status": "invalid", "connection_id": record.id,
                        "error": "The %s of the configured stream %s cannot change (it is "
                                 "%s). Give the entry a new name to start a new "
                                 "connection." % (fixed.replace("_", " "), body["name"],
                                                  record.body.get(fixed))}, False
        rule_id = record.body.get("collect_rule_id") or ""
        saved = store.reveal("collect_rules", rule_id).body if store.exists(
            "collect_rules", rule_id) else None
        if saved is None:
            return {"status": "invalid", "connection_id": record.id,
                    "error": "The collect rule of the configured stream %s is gone. "
                             "Delete the connection; it is created again on the next "
                             "tick." % (body["name"],)}, False
        from .drafts import read_draft
        draft = read_draft(store, dict(body, connection_id=record.id, name=None))
        wanted = {name: value for name, value in body["config"].items() if value is not None}
        interval = body.get("interval") or saved.get("interval")
        if join_config(saved.get("config") or {}) == wanted \
                and interval == saved.get("interval"):
            return {"status": "running", "connection_id": record.id, "error": None}, False

        def change(collect: Dict[str, Any]) -> None:
            collect["config"] = split_config(draft.source_type, "stream", wanted)
            collect["interval"] = interval
        store.mutate("collect_rules", rule_id, change)
        svc.worker.forget(record.id)
        return {"status": "running", "connection_id": record.id, "error": None}, True

    # -- threat-intelligence feeds -------------------------------------------------------

    def configured_items(self) -> List[Any]:
        """The entries of the `threat_feeds` setting as written: built-in names and
        feed definitions."""
        from trailgrep.enrich.threatintel import FEEDS
        wanted = _setting(self.svc, "threat_feeds", "TRAILGREP_THREAT_FEEDS")
        if wanted in (None, "", False):
            return []
        if wanted is True or wanted == "all":
            return list(FEEDS)
        if isinstance(wanted, str):
            return [part.strip() for part in wanted.split(",") if part.strip()]
        return list(wanted) if isinstance(wanted, (list, tuple)) else [wanted]

    def feeds(self) -> List[Any]:
        """The feeds to keep fresh, as `Feed` objects: those the configuration names
        and those made through the API (`feeds.py`). A bad entry is kept as a `failed`
        status and left out."""
        from . import feeds as catalog
        found = []
        for name, _managed_by, feed, problem in catalog.all_entries(self.svc, self):
            if feed is not None:
                found.append(feed)
                continue
            self._feeds[name] = {"status": "failed", "error": problem}
            self._log_once("threat feed %s: %s" % (name, problem))
        return found

    def feed_status(self, name: str) -> Dict[str, Any]:
        """What the last refresh of a feed did, since this server started: `status`
        (`fresh` or `failed`), `error`, `at`, `indicators`, `changed`. Empty before
        the first one."""
        return dict(self._feeds.get(name) or {})

    def forget_feed(self, name: str) -> None:
        """Drop what is remembered about a feed that was changed or deleted."""
        self._feeds.pop(name, None)

    def lookup_store(self) -> Any:
        """Where feed tables go: the folder the lookups service reads."""
        from trailgrep.enrich.tables import LookupTableStore, default_store
        files = getattr(self.svc.app.services.get("lookups"), "files", None)
        if files is not None:
            return files
        data_dir = (getattr(self.svc.app, "config", None) or {}).get("data_dir")
        return LookupTableStore(os.path.join(str(data_dir), "lookups")) if data_dir \
            else default_store()

    def _record(self, name: str, result: Any, now: float) -> bool:
        """Finish one refresh: make the table it wrote the one that queries read,
        remember what it did, and only then tell the detections service about new
        indicators. Returns whether the feed was fetched."""
        from trailgrep.enrich.threatintel import FeedError
        from .metering import rfc3339
        if isinstance(result, FeedError):
            self._feeds[name] = {"status": "failed", "error": str(result),
                                 "at": rfc3339(now)}
            self.svc.app.log("connections: threat feed %s was not refreshed: %s"
                             % (name, result))
            return False
        if not getattr(result, "not_modified", False):
            self.publish(result.table)
        self._feeds[name] = {"status": "fresh", "error": None, "at": rfc3339(now),
                             "indicators": result.total, "changed": result.changed}
        self._tell_detect(result)
        return True

    def _lookups(self) -> Any:
        """The lookups service when it reads the folder the feeds write to, else None."""
        services = getattr(self.svc.app, "services", None)
        lookups = services.get("lookups") if hasattr(services, "get") else None
        return lookups if getattr(lookups, "files", None) is not None else None

    def publish(self, table: str) -> None:
        """Make the table a refresh has just written the one `lookuptable(...)` reads.

        A refresh replaces the table's file. Queries and rules read tables through the
        lookups service, which answers from its own record of each table and brings
        the records up to date with the files once a minute. Left to that, a query, and
        the check of past events that a refresh starts, would read the rows from before
        the refresh for up to a minute. So the record of this one table is brought up
        to date here, before the refresh returns."""
        lookups = self._lookups()
        sync = getattr(lookups, "reconcile", None)
        if not callable(sync):
            return
        try:
            try:
                sync(only=table)
            except TypeError:
                sync()  # a lookups service without the one-table form: check them all
        except Exception as err:  # noqa: BLE001 - the tick of the lookups service retries
            self.svc.app.log("connections: the lookup table %s was written but queries "
                             "read the earlier rows until the lookups service picks it "
                             "up: %s: %s" % (table, type(err).__name__,
                                             " ".join(str(err).split())[:200]))

    def table_written_at(self, table: str, file_time: Optional[str]) -> Optional[str]:
        """When the table that queries read was last written: the time on the lookups
        service's record of it, or None while it has no record. Without a lookups
        service the file is what is read, so its own time is the answer."""
        lookups = self._lookups()
        if lookups is None:
            return file_time
        try:
            found = lookups.info(table)
        except Exception:  # noqa: BLE001 - no record: not readable yet
            return None
        return None if found.get("builtin") else found.get("updated_at")

    def _tell_detect(self, result: Any) -> None:
        """A refresh added indicators: the detections service then checks the past
        days against them. Whatever goes wrong there, the refresh stays done."""
        added = getattr(result, "added", 0)
        if not added:
            return
        services = getattr(self.svc.app, "services", None)
        detect = services.get("detect") if hasattr(services, "get") else None
        hook = getattr(detect, "feed_refreshed", None)
        if not callable(hook):
            return
        try:
            hook(result.table, added)
        except Exception as err:  # noqa: BLE001 - never fail the refresh for this
            self.svc.app.log("connections: the detections service could not start its "
                             "check of past events for the feed table %s: %s: %s"
                             % (result.table, type(err).__name__,
                                " ".join(str(err).split())[:200]))

    def refresh_feeds(self, now: float) -> int:
        """Refresh the feeds that are due, one after the other. Each is finished (its
        table readable, the detections service told) before the next is fetched.
        Returns how many were fetched."""
        from trailgrep.enrich.threatintel import FeedError, is_due, refresh
        from . import feeds as catalog
        from .metering import rfc3339
        feeds = self.feeds()
        if not feeds or not self._refreshing.acquire(False):
            return 0
        fetched = 0
        try:
            files = self.lookup_store()
            transport = getattr(self.svc.clients, "feed_transport", None)
            for feed in feeds:
                try:
                    if not is_due(feed, files, rfc3339(now)):
                        continue
                    result = refresh(feed, transport, rfc3339(now), files,
                                     catalog.secrets(self.svc))  # type: Any
                except FeedError as err:
                    result = err
                except Exception as err:  # noqa: BLE001 - one feed must not stop the others
                    result = FeedError("%s: %s" % (type(err).__name__, err))
                fetched += 1 if self._record(feed.name, result, now) else 0
        finally:
            self._refreshing.release()
        return fetched

    def refresh_one(self, feed: Any, now: float, wait: float = 30.0) -> Any:
        """Fetch one feed now, due or not. Returns the `RefreshResult`, the `FeedError`
        that stopped it, or None when another refresh did not finish within `wait`."""
        from trailgrep.enrich.threatintel import FeedError, refresh
        from .metering import rfc3339
        if not self._refreshing.acquire(True, wait):
            return None
        try:
            try:
                from .feeds import secrets
                result = refresh(feed, getattr(self.svc.clients, "feed_transport", None),
                                 rfc3339(now), self.lookup_store(),
                                 secrets(self.svc))  # type: Any
            except FeedError as err:
                result = err
            except Exception as err:  # noqa: BLE001 - a table that cannot be read, say
                result = FeedError("%s: %s" % (type(err).__name__, err))
            self._record(feed.name, result, now)
        finally:
            self._refreshing.release()
        return result

    # -- the tick ------------------------------------------------------------------------

    def tick(self, now: float, submit: Any = None) -> Dict[str, int]:
        """Do what is due. `submit` runs a call on another thread (a started service
        passes its pool, so a slow feed does not hold up the tick)."""
        out = {"streams": 0, "feeds": 0}
        if now >= self._next_streams:
            self._next_streams = now + STREAMS_SECONDS
            try:
                out["streams"] = self.ensure_streams()
            except Exception as err:  # noqa: BLE001 - the tick goes on
                self._log_once("configured streams: %s: %s" % (type(err).__name__, err))
        if now >= self._next_feeds:
            self._next_feeds = now + FEEDS_SECONDS
            try:
                if submit is not None:
                    submit(self.refresh_feeds, now)
                else:
                    out["feeds"] = self.refresh_feeds(now)
            except Exception as err:  # noqa: BLE001
                self._log_once("threat feeds: %s: %s" % (type(err).__name__, err))
        self.last = out
        return out


__all__ = ["Configured", "FEEDS_SECONDS", "MANAGED_BY", "STREAMS_SECONDS",
           "stream_definitions"]
