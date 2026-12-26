"""Translation endpoints: a query from another language, and Sigma rules into rule files.

`POST /v1/query/translate` (`query:run`)

    {"query": "index=aws eventName=ConsoleLogin | stats count by user", "source": "spl"}

    `source` is `spl`, `sigma`, `scanner` or `auto` (the default). `case_sensitive`,
    `source_type` and `index` are optional; see `trailgrep.translate.translate`. The answer
    is the translation: `query` or `rule`, `notes`, `warnings`, `unsupported`, `complete`.

`POST /v1/rules/import-sigma` (`rules:write`)

    The body is one Sigma rule, several YAML documents, or a zip archive of `.yml` files.
    Send YAML as `application/yaml` or `text/plain` and a zip as `application/zip`. A JSON
    body works too: `{"yaml": "..."}`, `{"rules": ["...", "..."]}` or
    `{"files": [{"name": "a.yml", "text": "..."}]}`, with the same options as fields.
    Options, in the query string or the JSON body: `source_type`, `index`,
    `case_sensitive`. The answer lists the converted rules with their notes and the rule
    file text, and the refused rules with the reasons.

    With `?save=true` each converted rule is stored in `staging` (a rule Sigma marks
    deprecated is stored `paused`). A rule whose id is already taken is not overwritten;
    it comes back with `saved: false` and the reason.

Nothing here reaches the search engine: translating is text in, text out.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.api import ApiError

MAX_TEXT_CHARS = 2000000
_ZIP_TYPES = ("application/zip", "application/x-zip-compressed", "application/x-zip")
_ZIP_SIGNATURE = b"PK\x03\x04"
_TRUE = ("1", "true", "yes", "on")


def register(router: Any) -> None:
    router.post("/v1/query/translate", translate_query, permission="query:run")
    router.post("/v1/rules/import-sigma", import_sigma, permission="rules:write",
                audit="rule.import_sigma")


# --------------------------------------------------------------------------- options


def _flag(value: Any, name: str) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in _TRUE + ("0", "false", "no", "off", ""):
        return value.strip().lower() in _TRUE
    raise ApiError.bad_request("`%s` must be true or false." % name, field=name)


def _name(value: Any, name: str) -> Optional[str]:
    if value is None or value == "":
        return None
    if not isinstance(value, str) or len(value) > 200 or value != value.strip():
        raise ApiError.bad_request("`%s` must be a name as text." % name, field=name)
    return value


def _options(request: Any, body: Dict[str, Any]) -> Dict[str, Any]:
    """`source_type`, `index` and `case_sensitive` from the body or the query string."""
    def pick(name: str) -> Any:
        return body[name] if body.get(name) is not None else request.query.get(name)
    return {"source_type": _name(pick("source_type"), "source_type"),
            "index": _name(pick("index"), "index"),
            "case_sensitive": _flag(pick("case_sensitive"), "case_sensitive")}


def _bad(err: Any) -> ApiError:
    """A translator's "cannot read this" as a 400 with the position when it has one."""
    details: Dict[str, Any] = {}
    if getattr(err, "position", None) is not None:
        details["position"] = err.position
    message = str(getattr(err, "message", None) or err)
    return ApiError.bad_request("The text could not be read: %s." % message.rstrip("."),
                                code="untranslatable", **details)


# --------------------------------------------------------------------------- query


def translate_query(app: Any, request: Any) -> Any:
    from trailgrep.translate import SOURCES, TranslateError, translate

    body = request.json_object()
    text = body.get("query")
    if not isinstance(text, str) or not text.strip():
        raise ApiError.bad_request(
            "`query` is required: the query or rule text to translate, for example "
            "`index=aws eventName=ConsoleLogin | stats count by user`.", field="query")
    if len(text) > MAX_TEXT_CHARS:
        raise ApiError.bad_request("`query` may be at most %d characters." % MAX_TEXT_CHARS,
                                   field="query")
    source = body.get("source", body.get("from"))
    if source is None or source == "":
        source = "auto"
    if not isinstance(source, str) or source.lower() not in SOURCES:
        raise ApiError.bad_request("`source` must be one of %s." % ", ".join(SOURCES),
                                   field="source")
    options = _options(request, body)
    try:
        translation = translate(text, source.lower(), options["case_sensitive"],
                                options["source_type"], options["index"])
    except TranslateError as err:
        raise _bad(err)
    return translation.to_dict()


# --------------------------------------------------------------------------- Sigma import


def _text_item(value: Any, where: str) -> str:
    if isinstance(value, dict):
        import yaml
        return yaml.safe_dump(value, sort_keys=False)
    if not isinstance(value, str) or not value.strip():
        raise ApiError.bad_request("`%s` must be Sigma rule text." % where, field=where)
    return value


def _upload(request: Any) -> Tuple[str, Any, Dict[str, Any]]:
    """What was sent: `("zip", bytes, body)`, `("files", [(name, text)], body)` or
    `("text", yaml text, body)`. `body` is the JSON object when there was one."""
    raw = request.body or b""
    if not raw.strip():
        raise ApiError.bad_request(
            "Send a Sigma rule as YAML, several rules as YAML documents, or a zip archive "
            "of .yml files.")
    if request.content_type in _ZIP_TYPES or raw.startswith(_ZIP_SIGNATURE):
        return "zip", raw, {}
    if request.content_type == "application/json":
        body = request.json_object()
        if body.get("archive") is not None:
            try:
                return "zip", base64.b64decode(str(body["archive"]), validate=True), body
            except (binascii.Error, ValueError):
                raise ApiError.bad_request("`archive` must be a zip file in base64.",
                                           field="archive")
        if body.get("files") is not None:
            files = body["files"]
            if not isinstance(files, list) or not files:
                raise ApiError.bad_request("`files` must be a list of {name, text}.",
                                           field="files")
            pairs: List[Tuple[str, str]] = []
            for number, item in enumerate(files):
                where = "files[%d]" % number
                if not isinstance(item, dict):
                    raise ApiError.bad_request("`%s` must be {name, text}." % where, field=where)
                pairs.append((str(item.get("name") or "rule-%d.yml" % (number + 1)),
                              _text_item(item.get("text"), where + ".text")))
            return "files", pairs, body
        if body.get("rules") is not None:
            rules = body["rules"]
            if not isinstance(rules, list) or not rules:
                raise ApiError.bad_request("`rules` must be a list of Sigma rules.",
                                           field="rules")
            return "files", [("rules[%d]" % number, _text_item(item, "rules[%d]" % number))
                             for number, item in enumerate(rules)], body
        for key in ("yaml", "text", "rule"):
            if body.get(key) is not None:
                return "text", _text_item(body[key], key), body
        if "detection" in body or "correlation" in body:
            return "text", _text_item(body, "rule"), {}
        raise ApiError.bad_request(
            "The JSON body needs `yaml` (rule text), `rules` (a list of rule texts), "
            "`files` (a list of {name, text}) or `archive` (a zip in base64).")
    return "text", request.text(), {}


def _rulebook(app: Any) -> Any:
    """The rule set of the running detection service, or one over the store."""
    service = (getattr(app, "services", None) or {}).get("detect")
    book = getattr(service, "rulebook", None)
    if book is not None:
        return book
    from trailgrep.detect.rulebook import RuleBook
    return RuleBook(app.store, getattr(app, "now", None))


def _save(app: Any, request: Any, rule: Dict[str, Any]) -> Dict[str, Any]:
    """Store one converted rule. Returns `{"saved": bool, "status" | "error": ...}`."""
    doc = dict(rule)
    if doc.get("status") != "paused":
        doc["status"] = "staging"
    try:
        stored, _record, _notes = _rulebook(app).create(doc, actor=request.principal,
                                                        can_promote=False)
    except Exception as err:  # noqa: BLE001 - validation and conflicts are reported per rule
        if getattr(err, "status", 500) >= 500 and type(err).__name__ != "RuleError":
            raise
        message = getattr(err, "message", None) or str(err)
        return {"saved": False, "error": str(message)}
    return {"saved": True, "status": stored.status}


def import_sigma(app: Any, request: Any) -> Any:
    from trailgrep.translate import (TranslateError, convert_sigma, convert_sigma_archive,
                                  convert_sigma_files)

    kind, payload, body = _upload(request)
    options = _options(request, body)
    save = request.bool_query("save") or _flag(body.get("save"), "save")
    args = (options["source_type"], options["index"], options["case_sensitive"])
    try:
        if kind == "zip":
            result = convert_sigma_archive(payload, *args)
        elif kind == "files":
            result = convert_sigma_files(payload, *args)
        else:
            if len(payload) > MAX_TEXT_CHARS:
                raise ApiError.bad_request(
                    "The rule text may be at most %d characters; send a zip archive for "
                    "more." % MAX_TEXT_CHARS)
            result = convert_sigma(payload, *args)
    except TranslateError as err:
        raise _bad(err)

    rules: List[Dict[str, Any]] = []
    saved = 0
    for converted in result.rules:
        entry = converted.to_dict()
        entry["yaml"] = converted.to_yaml()
        if save:
            entry.update(_save(app, request, converted.rule))
            if entry["saved"]:
                entry["rule"] = dict(converted.rule, status=entry["status"])
                saved += 1
        rules.append(entry)
    out: Dict[str, Any] = {
        "rules": rules,
        "refused": [refusal.to_dict() for refusal in result.refusals],
        "converted": len(rules),
        "refused_count": len(result.refusals),
    }
    if save:
        out["saved"] = saved
    return out
