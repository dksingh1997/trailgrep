"""What the setup pages do with a draft before anything is saved: test it, look into the
bucket, preview how its events will parse, and get the commands that link an AWS account.

Every function takes the service (for its store and its `Clients`) and the request
body, and writes nothing.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Mapping, Optional

from . import awslink, cloudlink, cloudstorage
from .checks import (Check, all_ok, check, pull_checks, pull_failure, storage_checks,
                     storage_failure, stream_checks)
from .discover import discover as discover_store
from .discover import keys_pattern, newest_note, newest_objects, read_newest, sniff
from .catalog import storage_fields
from .drafts import Draft, no_placeholders, read_account, read_draft
from .errors import ConnectionsError, bad, failed_checks
from .ingestrules import (BUFFER_COMPRESSION, BUFFER_FORMAT, BUFFER_KEY_REGEX, build_rule,
                          collect_prefix, compile_checked)
from .preview import (DEFAULT_EVENTS, MAX_EVENTS, MAX_FILES, SAMPLE_KEY, MemoryStore,
                      preview_objects, samples_object)


def run_checks(svc: Any, draft: Draft) -> List[Check]:
    """The checks of a draft, by how it connects."""
    if draft.method == "s3":
        return storage_checks(svc.clients, draft.account or {}, draft.prefix, draft.source,
                              draft.rule.get("key_regex"))
    if draft.method == "pull":
        return pull_checks(svc.clients, draft.source_type, dict(draft.config))
    if draft.method == "stream":
        return stream_checks(svc.clients, dict(draft.config))
    return [check("receiver", "Create the endpoint", True,
                  "Nothing to check on your side yet. Trailgrep creates the endpoint and its "
                  "token when you save, then waits for the first event.", None, "skipped")]


def test(svc: Any, body: Any) -> Dict[str, Any]:
    """`POST /v1/connections/test`: the checks of a draft. Saves nothing."""
    draft = read_draft(svc.store, body)
    checks = run_checks(svc, draft)
    return {"ok": all_ok(checks), "source_type": draft.source_type, "method": draft.method,
            "checks": checks}


def _failed(found: Check, message: str) -> ConnectionsError:
    return failed_checks("%s %s %s" % (message, found["detail"], found["fix"] or ""), [found])


def _need_folder(account: Mapping[str, Any]) -> None:
    """A local account whose folder is missing lists as empty; say that it is missing."""
    path = account.get("path")
    if account.get("type") == "local" and not (isinstance(path, str) and os.path.isdir(path)):
        raise _failed(check("assume_role", "Open the folder", False,
                            "There is no folder at %s on the Trailgrep server." % (path,),
                            "Create the folder, or give the absolute path of the folder "
                            "that holds the log files."),
                      "Trailgrep could not look into the folder.")


def discover(svc: Any, body: Any) -> Dict[str, Any]:
    """`POST /v1/connections/discover`: the top prefixes of a bucket and the source types
    recognised under each. The body names the bucket as a draft does; `source_type` is
    not needed."""
    if not isinstance(body, dict):
        raise bad("Send a JSON object that names the bucket: `storage_account_id`, or "
                  "`storage_account` with the bucket and the role.")
    _account_id, account, _name = read_account(svc.store, body)
    prefix = awslink.check_prefix(body.get("prefix") or "")
    _need_folder(account)
    try:
        found = discover_store(svc.clients.object_store(account), prefix)
    except ConnectionsError:
        raise
    except Exception as err:  # noqa: BLE001 - said in words, with what to change
        raise _failed(storage_failure(err, account, prefix),
                      "Trailgrep could not look into the bucket.")
    found["bucket"] = (account.get("bucket") or account.get("container")
                       or account.get("path"))
    return found


def _limit(body: Mapping[str, Any]) -> int:
    limit = body.get("limit", DEFAULT_EVENTS)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_EVENTS:
        raise bad("`limit` must be a whole number from 1 to %d." % (MAX_EVENTS,), field="limit")
    return limit


def _samples(body: Mapping[str, Any]) -> Optional[List[Any]]:
    samples = body.get("samples")
    if samples is None:
        return None
    if isinstance(samples, (str, dict)):
        samples = [samples]
    if not isinstance(samples, list) or not samples or any(
            not isinstance(item, (str, dict)) for item in samples):
        raise bad("`samples` must be a list of events: JSON objects, or text lines as "
                  "strings.", field="samples")
    if len(samples) > 500:
        raise bad("`samples` holds %d events; send at most 500." % (len(samples),),
                  field="samples")
    return samples


def _as_posted(samples: List[Any]) -> List[Any]:
    """Pasted samples of a source that is not read from files, as its receiver or
    collector would hand them on: a string that holds a JSON object is that event (also
    when it was pasted pretty-printed, over several lines); anything else is a text
    line."""
    out: List[Any] = []
    for item in samples:
        if isinstance(item, str) and item.lstrip().startswith("{"):
            try:
                parsed = json.loads(item)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict) and parsed:
                out.append(parsed)
                continue
        out.append(item)
    return out


def preview(svc: Any, body: Any) -> Dict[str, Any]:
    """`POST /v1/connections/preview`: parse the newest files or events of a draft and
    describe each event. `format`, `compression`, `key_regex` and `transforms` in the
    body are applied, so the page can call this again on every change.

    Where the events come from, in this order: `samples` in the body; the newest files
    under the prefix (S3); what the connection already collected (`connection_id`); one
    read from the vendor (pull).

    When files were looked for, `scanned` says how far that went. With
    `scanned.truncated` the files shown need not be the newest, and no file shown does
    not mean that none is there: a warning says which of the two (`read_newest`).
    """
    draft = read_draft(svc.store, body)
    limit = _limit(body)
    samples = _samples(body)
    rule_body = draft.rule_body("preview")
    origin = "samples"
    store: Any = None
    infos: List[Any] = []
    scanned: Optional[Dict[str, Any]] = None
    if samples is not None:
        if draft.method != "s3":
            samples = _as_posted(samples)
        if any(isinstance(item, dict) for item in samples):
            chosen = BUFFER_FORMAT  # already records: a file format does not apply
        elif draft.method != "s3":
            chosen = "text"         # lines, as a sender would post them
        else:
            chosen = rule_body.get("format")  # lines of a file: the format under test
        rule_body.update(format=chosen, compression="none", key_regex=None, prefix="")
        store = MemoryStore({SAMPLE_KEY: samples_object(samples)})
    elif draft.method == "s3":
        origin = "files"
    else:
        rule_body.update(format=BUFFER_FORMAT, compression=BUFFER_COMPRESSION,
                         key_regex=BUFFER_KEY_REGEX, prefix="")
    plan = compile_checked(build_rule("preview", rule_body))

    if samples is not None:
        infos = list(store.list(""))
    elif draft.method == "s3":
        account = draft.account or {}
        _need_folder(account)
        try:
            store = svc.clients.object_store(account)
            infos, scanned = read_newest(store, draft.prefix, plan.matches, want=MAX_FILES)
        except ConnectionsError:
            raise
        except Exception as err:  # noqa: BLE001
            raise _failed(storage_failure(err, account, draft.prefix),
                          "Trailgrep could not read sample files.")
    else:
        collected = _collected(svc, draft, plan)
        if collected is not None:
            origin = "collected"
            store, infos, scanned = collected
        elif draft.method == "pull":
            origin = "vendor"
            from .checks import sample_events
            try:
                events = sample_events(svc.clients, draft.source_type, dict(draft.config),
                                       limit)
            except ConnectionsError:
                raise
            except Exception as err:  # noqa: BLE001
                raise _failed(pull_failure(err, draft.source_type,
                                           [value for value in draft.config.values()
                                            if isinstance(value, str)]),
                              "Trailgrep could not read sample events from the vendor.")
            store = MemoryStore({SAMPLE_KEY: samples_object(events)} if events else {})
            plan = compile_checked(build_rule("preview", dict(
                rule_body, compression="none", key_regex=None)))
            infos = list(store.list(""))
        else:
            raise bad("Nothing has arrived for this %s source yet. Paste one or more "
                      "events into `samples` to see how they will parse."
                      % (draft.method,), field="samples")

    found = preview_objects(store, infos, plan, limit)
    cut = bool(scanned and scanned["truncated"])
    if not infos and not found["warnings"]:
        skipped = _skipped_by_pattern(store, draft, plan, cut) if origin == "files" else None
        if skipped is not None:
            found["warnings"].append(skipped["message"])
            found["suggestion"] = skipped["suggestion"]
        elif not cut:
            found["warnings"].append(
                "No file under this prefix matches this source type yet. Check the prefix "
                "with Discover, or paste events into `samples`."
                if origin == "files" else
                "The vendor returned no events for the sample window, which is normal for "
                "a quiet account. Paste events into `samples` to see how they will parse.")
    if scanned is not None:
        found["scanned"] = scanned
        note = newest_note(scanned, len(infos), origin == "collected")
        if note:
            found["warnings"].append(note)
    found.update(source_type=draft.source_type, method=draft.method, origin=origin,
                 index=draft.index, format=plan.format, compression=plan.compression,
                 transforms=plan.rule.steps or [{"type": "normalize"}])
    return found


def _skipped_by_pattern(store: Any, draft: Draft, plan: Any,
                        cut: bool = False) -> Optional[Dict[str, Any]]:
    """Files lie under the prefix but the key pattern lets none through: say so, and say
    which pattern would. None when the prefix is simply empty. `cut`: not everything
    under the prefix was listed, so this is said of the files that were."""
    if store is None or plan.key_pattern is None:
        return None
    try:
        there = newest_objects(store, draft.prefix, lambda key: True, want=MAX_FILES)
    except Exception:  # noqa: BLE001 - the plain warning is used instead
        return None
    if not there:
        return None
    keys = [info.key for info in there]
    pattern = keys_pattern(keys)
    looks_like = sniff(store, keys[0])
    suggestion: Dict[str, Any] = {"key_regex": pattern, "sample_key": keys[0]}
    if looks_like:
        suggestion.update(source_type=looks_like[0].source_type, name=looks_like[0].title,
                          evidence=looks_like[0].evidence)
    same = bool(looks_like) and looks_like[0].source_type == draft.source_type
    message = ("Files are stored under this prefix (for example %s), but their names do "
               "not match the layout %s normally has, so %s would be read. "
               % (keys[0], draft.source.title, "none of these" if cut else "none"))
    if same:
        message += ("Their content does look like %s. Set `key_regex` to %s to read every "
                    "such file under the prefix." % (draft.source.title, pattern))
    elif looks_like:
        message += ("Their content looks like %s (%s). Choose that source type, or set "
                    "`key_regex` to %s to read them as %s anyway."
                    % (looks_like[0].title, looks_like[0].source_type, pattern,
                       draft.source.title))
    else:
        message += ("Set `key_regex` to %s to read them anyway, or check the prefix with "
                    "Discover." % (pattern,))
    return {"message": message, "suggestion": suggestion}


def _collected(svc: Any, draft: Draft, plan: Any) -> Any:
    """The newest buffers a saved collect connection wrote, or None."""
    if not draft.connection_id:
        return None
    record = svc.store.find("connections", draft.connection_id)
    rule_id = record.body.get("collect_rule_id") if record is not None else None
    if not rule_id:
        return None
    store = svc.clients.system_store()
    infos, scanned = read_newest(store, collect_prefix(rule_id), plan.matches,
                                 want=MAX_FILES)
    return (store, infos, scanned) if infos else None


def link(svc: Any, body: Any) -> Dict[str, Any]:
    """`POST /v1/storage-accounts/link`: the external ID and every way to create the role
    for one bucket. The page keeps `external_id` and sends it back when it saves."""
    if not isinstance(body, dict):
        raise bad("Send a JSON object with `bucket`, and `prefix` when the role should "
                  "only read part of the bucket.")
    if cloudstorage.kind_of(body) in cloudstorage.CLOUD_TYPES:
        # Google Cloud Storage or Azure Blob Storage: there is no role to assume, so
        # the answer is the commands that create a read-only key or SAS token.
        return cloudlink.instructions(body, svc.clients.clock())
    if body.get("type") not in (None, "", "s3"):
        raise bad("`type` must be s3, gcs or azure here: the kind of storage to create a "
                  "read-only credential for. A local folder needs none.", field="type")
    config = svc.app.config
    return awslink.link_instructions(
        body.get("bucket"), body.get("prefix") or "", body.get("external_id"),
        trailgrep_role_arn=(body.get("trailgrep_role_arn") or config.get("service_role_arn")
                         or os.environ.get("TRAILGREP_SERVICE_ROLE_ARN") or None),
        template_url=(body.get("template_url") or config.get("log_access_template_url")
                      or os.environ.get("TRAILGREP_LOG_ACCESS_TEMPLATE_URL") or None),
        region=body.get("region"), create_queue=body.get("create_queue", True) is not False,
        kms_key_arns=body.get("kms_key_arns"), role_name=body.get("role_name"),
        account_id=body.get("account_id"))


def test_account(svc: Any, body: Any) -> Dict[str, Any]:
    """`POST /v1/storage-accounts/test`: the access checks of a storage account that is
    not saved, as `POST /v1/storage-accounts/link` hands it out under `test`. It
    verifies the role and the external ID (assumed with it, refused without it), then
    the listing, one read and the queue. Saves nothing."""
    if not isinstance(body, dict):
        raise bad("Send a JSON object with `storage_account` (bucket, role_arn, "
                  "external_id) and `prefix`: the `test.body` of POST "
                  "/v1/storage-accounts/link.")
    given = body.get("storage_account")
    given = given if isinstance(given, dict) else {}
    no_placeholders(given, storage_fields(cloudstorage.kind_of(given)), "storage_account.")
    _account_id, account, _name = read_account(svc.store, body)
    prefix = awslink.check_prefix(body.get("prefix") or "")
    checks = storage_checks(svc.clients, account, prefix)
    role = [item for item in checks if item["id"] == "assume_role"][0]
    return {"ok": all_ok(checks), "checks": checks,
            "role_verified": bool(role["ok"]) and bool(account.get("role_arn")),
            "external_id_required": (None if not (role["ok"] and account.get("role_arn"))
                                     else role.get("cause") != "external_id_not_required"),
            "next": ("Create the connection: POST /v1/connections with `source_type`, "
                     "this `storage_account` and the `prefix`."
                     if all_ok(checks) else "Fix the failing step and run this again.")}


__all__ = ["discover", "link", "preview", "run_checks", "test", "test_account"]
