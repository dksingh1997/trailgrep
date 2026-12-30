"""Declarative transform steps, applied to each record before it becomes an event.

A step is a dict with a `type` and the options of that type:

    {"type": "add_field", "field": "env", "value": "prod"}
    {"type": "set", "field": "severity", "expression": "if(status >= 500, \\"high\\", \\"low\\")"}
    {"type": "drop", "expression": "level == \\"debug\\""}
    {"type": "lookup", "table": "assets", "field": "client.ip", "match": "cidr", "target": "asset"}

Field names are dotted paths (`user.name`). Steps see the record after source keys
starting with `_` were renamed (`_raw` is `src_raw`), and may not write to names that
start with `_`. Any step may carry `when`, an expression: the step then runs only for
events where it is true.

Shape and metadata
- `add_field` sets `field` to a fixed `value` (`overwrite: false` keeps an existing one).
- `add_metadata` stores `{"rule_id", "rule", "index", "key"}`: the index rule's id and
  name, the target index and the object key. `field` defaults to `metadata`; `include`
  picks some of the four.
- `extract_timestamp` sets the event time from the first of `fields` that holds one:
  RFC 3339, RFC 2822 or an epoch number in seconds, milliseconds, microseconds or
  nanoseconds. `regex`, with one capture group, picks the time out of a longer string.
  `format` is a `strptime` format for anything else; `timezone` applies to times
  without an offset.
- `parse_json_fields` replaces a string that holds a JSON object or array by its value
  (`fields: "*"` does it for every text field).
- `unroll_array` turns one event with an array into one event per element; each copy
  has the element in place of the array, or at `target`; `index_field` receives the
  element's position.
- `rename`, `drop_fields`, `flatten`, `truncate`, `coalesce`, `convert`, `lowercase`,
  `uppercase` reshape fields.
- `normalize` calls the source type's mapping and stores the result under `ecs`.

Expressions (the query language's expressions, see `trailgrep.enrich.exprs`)
- `set` (field = expression), `filter` (keep when true), `drop` (drop when true),
  `sample`, `dedupe`, and `script`, a small safe language for everything else
  (`trailgrep.enrich.script`).

Parsing
- `parse_kv`, `parse_regex`, `parse_grok`, `parse_csv`, `parse_syslog`, `parse_cef`,
  `parse_leef`, `parse_url`, `parse_xml`.

Privacy
- `redact` (mask, remove or keyed HMAC-SHA256) and `hash`.

Enrichment
- `lookup` (a named lookup table), `geoip` (a MaxMind DB lookup table), `threat_intel`
  (indicator tables written by the threat feeds), and the older `lookup_enrich`, which
  reads a CSV file by `path`.

Code
- `python` calls a function with the event. It returns the event, `None` to drop it, or
  a list of events. It runs arbitrary code, so `compile_steps` refuses it unless the
  caller passes `allow_python=True`.

`compile_steps` checks the steps once and returns plain functions
`step(event, metadata)`. Each returns the event, `None` to drop it, or a list of events
to fan it out. A step never raises because of what an event holds; a mistake in a
step's options is a `TransformError` from `compile_steps` that names the step and the
option. `preview_steps` runs steps over sample events and reports what each one did.
"""

from __future__ import annotations

import copy
import csv
import importlib
import json
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from trailgrep.core import jsondepth
from trailgrep.enrich import geoip as _geoip
from trailgrep.enrich import grok as _grok
from trailgrep.enrich import redact as _redact
from trailgrep.enrich import script as _script
from trailgrep.enrich import steps_basic as _steps_basic
from trailgrep.enrich import steps_logs as _steps_logs
from trailgrep.enrich import steps_lookup as _steps_lookup
from trailgrep.enrich import steps_parse as _steps_parse
from trailgrep.enrich import steps_threat as _steps_threat
from trailgrep.enrich.exprs import compile_expression, truthy
from trailgrep.enrich.fields import (  # noqa: F401 - the path helpers are part of this API
    Event,
    TransformError,
    check_options as _check_options,
    clone as _clone,
    get_path,
    iter_leaf_paths,
    pop_path,
    set_path,
    split_path,
)
from trailgrep.enrich.steps_lookup import StepContext
from trailgrep.enrich.timestamps import (  # noqa: F401
    TIME_CACHE_SIZE,
    TIME_FIELD,
    make_time_extractor,
    parse_timestamp,
    parse_zone,
)

from .formats import decode_field_json

Step = Callable[[Event, Dict[str, Any]], Any]

_MISSING = object()
METADATA_KEYS = ("rule_id", "rule", "index", "key")


def _target(spec: Dict[str, Any], name: str, default: Any = _MISSING) -> Tuple[str, ...]:
    """Read a path option that a step writes to. Reserved names are refused."""
    value = spec.get(name, default)
    if value is _MISSING:
        raise TransformError("missing %r" % (name,))
    parts = split_path(value)
    if parts[0].startswith("_"):
        raise TransformError("%r: names starting with _ are reserved" % (value,))
    return parts


def _paths(spec: Dict[str, Any], name: str) -> List[Tuple[str, ...]]:
    """Read an option that lists field paths."""
    value = spec.get(name)
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)) or not value:
        raise TransformError("%r must be a list of field names" % (name,))
    return [split_path(item) for item in value]


# -- step builders -------------------------------------------------------------------


def _add_field(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("field", "value", "overwrite"))
    parts = _target(spec, "field")
    if "value" not in spec:
        raise TransformError("missing 'value'")
    value = spec["value"]
    shared = not isinstance(value, (dict, list))
    overwrite = bool(spec.get("overwrite", True))

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        if overwrite or get_path(event, parts) is None:
            set_path(event, parts, value if shared else copy.deepcopy(value))
        return event

    return step


def _add_metadata(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("field", "include"))
    parts = _target(spec, "field", "metadata")
    include = spec.get("include")
    if include is not None:
        if isinstance(include, str):
            include = [include]
        if not isinstance(include, (list, tuple)) or not include \
                or any(name not in METADATA_KEYS for name in include):
            raise TransformError("'include' must list some of %s" % (", ".join(METADATA_KEYS),))

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        if include is None:
            set_path(event, parts, dict(metadata))
        else:
            set_path(event, parts, {name: metadata[name] for name in include
                                    if name in metadata})
        return event

    return step


def _extract_timestamp(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("fields", "regex", "format", "timezone"))
    fields = spec.get("fields")
    if isinstance(fields, str):
        fields = [fields]
    if not isinstance(fields, (list, tuple)) or not fields:
        raise TransformError("'fields' must be a list of field names")
    zone = None if spec.get("timezone") is None else parse_zone(spec["timezone"])
    extract = make_time_extractor(fields, spec.get("regex"), spec.get("format"), zone)

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        when = extract(event)
        if when is not None:
            event[TIME_FIELD] = when
        return event

    return step


def _parse_json_everywhere(node: Dict[str, Any], top: bool, depth: int) -> None:
    # What the text may nest: the limit of a whole event, less the levels above it.
    room = jsondepth.MAX_DEPTH - depth - 1
    for key, value in node.items():
        kind = type(value)
        if kind is str:
            if value.lstrip()[:1] in ("{", "[") and not (top and key[:1] == "_"):
                try:
                    node[key] = jsondepth.loads(value, room, decode_field_json)
                except (ValueError, RecursionError):
                    pass
        elif kind is dict and depth < 32:
            _parse_json_everywhere(value, False, depth + 1)


def _parse_json_fields(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("fields",))
    if spec.get("fields") == "*":
        def every(event: Event, metadata: Dict[str, Any]) -> Event:
            _parse_json_everywhere(event, True, 0)
            return event

        return every
    fields = _paths(spec, "fields")

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for parts in fields:
            value = get_path(event, parts)
            if type(value) is not str or value.lstrip()[:1] not in ("{", "["):
                continue
            try:
                # No deeper than a whole event may be, less the levels above the field.
                parsed = jsondepth.loads(value, jsondepth.MAX_DEPTH - len(parts),
                                         decode_field_json)
            except (ValueError, RecursionError):
                continue
            set_path(event, parts, parsed)
        return event

    return step


def _unroll_array(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("field", "target", "index_field"))
    parts = split_path(spec.get("field"))
    target = parts if spec.get("target") is None else _target(spec, "target")
    index_field = None if spec.get("index_field") is None else _target(spec, "index_field")

    def step(event: Event, metadata: Dict[str, Any]) -> Any:
        items = get_path(event, parts)
        if type(items) is not list or not items:
            return event
        pop_path(event, parts)
        out = []
        last = len(items) - 1
        for position, item in enumerate(items):
            child = event if position == last else _clone(event)
            set_path(child, target, item)
            if index_field is not None:
                set_path(child, index_field, position)
            out.append(child)
        return out

    return step


def _rename(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("fields",))
    fields = spec.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise TransformError("'fields' must map old names to new names")
    pairs = [(split_path(old), _target({"to": new}, "to")) for old, new in fields.items()]

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for old, new in pairs:
            value = pop_path(event, old, _MISSING)
            if value is not _MISSING:
                set_path(event, new, value)
        return event

    return step


def _drop_fields(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("fields",))
    fields = _paths(spec, "fields")

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        for parts in fields:
            pop_path(event, parts)
        return event

    return step


def _normalize(spec: Dict[str, Any], context: StepContext) -> Optional[Step]:
    _check_options(spec, ())
    normalize = getattr(context.source, "normalize", None)
    if normalize is None:
        return None  # nothing to do for a source type without a mapping

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        ecs = normalize(event)
        if ecs:
            event["ecs"] = ecs
        return event

    return step


def load_lookup_table(path: str, column: Optional[str] = None) -> Dict[str, Dict[str, str]]:
    """Read a CSV table into `{key: {other column: value}}`.

    column: the header of the key column; the first column when omitted. When a key
    occurs twice the first row wins. Empty cells are left out.
    """
    table: Dict[str, Dict[str, str]] = {}
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        header = [name.strip() for name in next(reader, [])]
        if not header:
            raise TransformError("lookup table %s has no header row" % (path,))
        if column is None:
            column = header[0]
        if column not in header:
            raise TransformError("lookup table %s has no column %r" % (path, column))
        key_index = header.index(column)
        for row in reader:
            if len(row) <= key_index or not row[key_index]:
                continue
            values = {name: cell for name, cell in zip(header, row) if cell and name != column}
            table.setdefault(row[key_index], values)
    return table


def _lookup_enrich(spec: Dict[str, Any], context: StepContext) -> Step:
    _check_options(spec, ("path", "field", "target", "column"))
    path = spec.get("path")
    if not isinstance(path, str) or not path:
        raise TransformError("missing 'path' of the CSV table")
    if not context.allow_files:
        raise TransformError("'path': reading a file by path is not allowed here; upload it "
                             "as a lookup table and use a lookup step")
    field = split_path(spec.get("field"))
    target = _target(spec, "target")
    try:
        table = load_lookup_table(path, spec.get("column"))
    except OSError as err:
        raise TransformError("cannot read lookup table %s: %s" % (path, err))

    def step(event: Event, metadata: Dict[str, Any]) -> Event:
        value = get_path(event, field)
        if value is None or type(value) in (dict, list):
            return event
        row = table.get(value if type(value) is str else str(value))
        if row is not None:
            set_path(event, target, dict(row))
        return event

    return step


def _python(spec: Dict[str, Any], context: StepContext) -> Step:
    if not context.allow_python:
        raise TransformError(
            "python steps run arbitrary code and are off unless the caller of compile_steps "
            "passes allow_python=True; only do that for steps read from a trusted local file")
    _check_options(spec, ("function",))
    function = spec.get("function")
    if isinstance(function, str):
        module_name, _, attribute = function.partition(":")
        if not module_name or not attribute:
            raise TransformError("'function' must look like package.module:function")
        try:
            function = getattr(importlib.import_module(module_name), attribute)
        except (ImportError, AttributeError) as err:
            raise TransformError("cannot load %s: %s" % (spec.get("function"), err))
    if not callable(function):
        raise TransformError("'function' must be a callable or a module:function name")

    def step(event: Event, metadata: Dict[str, Any]) -> Any:
        result = function(event)
        if result is None or type(result) is dict:
            return result
        if type(result) is list and all(type(item) is dict for item in result):
            return result
        raise TransformError("a python step must return an event, a list of events or None")

    return step


# -- the registry --------------------------------------------------------------------

_BUILDERS: Dict[str, Callable[[Dict[str, Any], StepContext], Optional[Step]]] = {
    "add_field": _add_field,
    "add_metadata": _add_metadata,
    "extract_timestamp": _extract_timestamp,
    "parse_json_fields": _parse_json_fields,
    "unroll_array": _unroll_array,
    "rename": _rename,
    "drop_fields": _drop_fields,
    "normalize": _normalize,
    "lookup_enrich": _lookup_enrich,
    "python": _python,
}
for _module in (_steps_basic, _redact, _steps_parse, _grok, _steps_logs, _steps_lookup, _geoip,
                _steps_threat, _script):
    _BUILDERS.update(_module.BUILDERS)
#: The step types that ship with Trailgrep. `step_types()` also lists the added ones.
STEP_TYPES = tuple(_BUILDERS)


def register_step(name: str,
                  builder: Callable[[Dict[str, Any], StepContext], Optional[Step]]) -> None:
    """Add a transform step type, for a plugin (`trailgrep.core.plugins`).

    `builder(spec, context)` is given the step as it is written in a connection (a dict
    with `type` and the step's own settings) and returns the step: a function of
    `(event, metadata)`, or None when the step has nothing to do. A shipped step type
    cannot be replaced, so that a connection means the same on every deployment.
    """
    if not isinstance(name, str) or not name or not name.replace("_", "").isalnum():
        raise ValueError("a step type is a short name of letters, digits and underscores, "
                         "not %r" % (name,))
    if name in STEP_TYPES:
        raise ValueError("the step type %s ships with Trailgrep and cannot be replaced"
                         % (name,))
    if not callable(builder):
        raise ValueError("the builder of the step type %s must be callable" % (name,))
    _BUILDERS[name] = builder


def step_types() -> Tuple[str, ...]:
    """Every step type a connection may use: the shipped ones, then the added ones."""
    return tuple(_BUILDERS)


def _shielded(step: Step, condition: Optional[Callable[[Event], Any]] = None) -> Step:
    """Wrap a built step: apply its `when` condition, and keep it from raising on an
    event nested deeper than Python can walk.

    The steps walk nested values with recursion. An event several hundred objects deep
    (it takes a hostile sender to make one) would end such a walk with RecursionError;
    the step then hands the event on as it is instead of raising.
    """
    if condition is None:
        def shielded(event: Event, metadata: Dict[str, Any]) -> Any:
            try:
                return step(event, metadata)
            except RecursionError:
                return event
    else:
        def shielded(event: Event, metadata: Dict[str, Any]) -> Any:
            try:
                return step(event, metadata) if truthy(condition(event)) else event
            except RecursionError:
                return event

    for name, value in vars(step).items():
        setattr(shielded, name, value)  # what a step shows of itself: geoip, script, seen
    return shielded


def _compile(steps: Sequence[Dict[str, Any]],
             context: StepContext) -> List[Tuple[int, str, Optional[Step]]]:
    """Build every step. Returns `(step number, type, function or None)`; None is a step
    that has nothing to do (a `normalize` for a source type without a mapping)."""
    if isinstance(steps, (str, bytes, dict)) or not isinstance(steps, (list, tuple)):
        raise TransformError("steps must be a list of step objects")
    compiled: List[Tuple[int, str, Optional[Step]]] = []
    for index, spec in enumerate(steps):
        if not isinstance(spec, dict):
            raise TransformError("step %d must be an object with a 'type'" % (index + 1,))
        kind = spec.get("type")
        builder = _BUILDERS.get(kind) if isinstance(kind, str) else None
        if builder is None:
            raise TransformError("step %d: unknown type %r (use one of %s)"
                                 % (index + 1, kind, ", ".join(step_types())))
        try:
            step = builder(spec, context)
            if step is not None:
                condition = None
                if spec.get("when") is not None:
                    condition = compile_expression(spec["when"], "when")
                if condition is not None or kind != "python":
                    # A python step is the caller's own code: its errors are its own.
                    step = _shielded(step, condition)
        except TransformError as err:
            raise TransformError("step %d (%s): %s" % (index + 1, kind, err))
        compiled.append((index + 1, kind, step))
    return compiled


def compile_steps(steps: Sequence[Dict[str, Any]], source: Any = None,
                  allow_python: bool = False, tables: Any = None,
                  allow_files: bool = True) -> List[Step]:
    """Check a list of step dicts and return one function per step.

    source: the rule's `SourceType`, used by `normalize`.
    allow_python: let `python` steps through. They run arbitrary code, so pass True
        only for steps that come from a trusted local file, never for steps that
        arrived through the API.
    tables: the `LookupTableStore` (or its directory) that `lookup`, `geoip` and
        `threat_intel` read named tables from; the default store when omitted
        (`$TRAILGREP_LOOKUP_DIR`, else `$TRAILGREP_DATA_DIR/lookups`).
    allow_files: let steps read a file named by a `path` option. Pass False for steps
        that arrived through the API, so they can only use named lookup tables.
    Raises TransformError naming the step and the option that is wrong.
    """
    context = StepContext(source, tables, allow_python, allow_files)
    return [step for _, _, step in _compile(steps, context) if step is not None]


def apply_steps(steps: Sequence[Step], event: Event, metadata: Dict[str, Any],
                on_error: Optional[Callable[[Exception], None]] = None, start: int = 0) -> Any:
    """Run `steps[start:]` over one event.

    Returns the event, `None` when a step dropped it, or a list of events when a step
    fanned it out. A step that raises is skipped for this event and reported to
    `on_error`; without `on_error` the exception propagates.
    """
    for index in range(start, len(steps)):
        try:
            result = steps[index](event, metadata)
        except Exception as err:
            if on_error is None:
                raise
            on_error(err)
            continue
        if result is None:
            return None
        if type(result) is list:
            out: List[Event] = []
            for child in result:
                done = apply_steps(steps, child, metadata, on_error, index + 1)
                if type(done) is list:
                    out.extend(done)
                elif done is not None:
                    out.append(done)
            return out
        event = result
    return event


# -- text that never became an event ---------------------------------------------------

#: The steps that hide values. A record that could not be parsed never reaches them.
PRIVACY_STEPS = ("redact", "hash")
#: How much of a refused record is kept: this many bytes of UTF-8, after masking.
REJECT_TEXT_BYTES = 4096
#: How much of it the masks are run over before it is cut to that size, and how much of
#: the masked end of a longer record is thrown away (see `TextMask.keep`).
REJECT_MASK_CHARS = 4 * REJECT_TEXT_BYTES
REJECT_TAIL_CHARS = 1024

STORED, MASKED, WITHHELD, NO_TEXT = "stored", "masked", "withheld", "none"


class TextMask(object):
    """What a rule's privacy steps mean for the text of a record that was refused.

    Such a record has no fields, so a step that hides named fields cannot be applied to
    it. Three cases, in `mode`:

    - `none`: the rule has no `redact` or `hash` step. The text may be kept as it is.
    - `patterns`: every such step is a `redact` with `pattern` or `patterns`. Those
      work on raw text, and are applied to all of it: a list of `fields` and a `when`
      condition are ignored, which can only hide more.
    - `fields`: a `redact` step that replaces whole fields, or a `hash` step. The text
      must not be kept at all.

    `signature` is a short hash of the privacy steps; it changes when they do.
    """

    def __init__(self, steps: Optional[Sequence[Dict[str, Any]]] = None):
        specs = [dict(step) for step in (steps or ())
                 if isinstance(step, dict) and step.get("type") in PRIVACY_STEPS]
        self.mode = "none"
        self.signature = ""
        self._scrub: List[Step] = []
        if not specs:
            return
        self.signature = _signature(specs)
        self.mode = "patterns"
        for spec in specs:
            if spec.get("type") != "redact" or not (spec.get("pattern") or spec.get("patterns")):
                self.mode = "fields"
                break
            wide = {name: value for name, value in spec.items()
                    if name not in ("fields", "when")}
            try:
                self._scrub.extend(compile_steps([wide], allow_files=False))
            except TransformError:
                self.mode = "fields"   # a step that cannot be built hides nothing: keep nothing
                break
        if self.mode == "fields":
            self._scrub = []

    def keep(self, text: Optional[str], cut: bool = False,
             limit: int = REJECT_TEXT_BYTES) -> Tuple[Optional[str], str, bool]:
        """What may be stored of a refused record: `(text, status, truncated)`.

        status: `stored` (as it was), `masked` (the pattern masks were applied),
        `withheld` (nothing is kept, because the rule hides whole fields) or `none`
        (there was no text). truncated: the text is only the start of the record.

        cut: `text` is already only the start of the record.

        The masks run over the first `REJECT_MASK_CHARS` characters and the result is
        cut to `limit` bytes. Where the masked text is only the start of a record, its
        last `REJECT_TAIL_CHARS` characters are dropped first: a secret that the cut
        went through would not match its pattern any more.
        """
        if text is None:
            return None, NO_TEXT, False
        if self.mode == "fields":
            return None, WITHHELD, False
        longer = cut or len(text) > REJECT_MASK_CHARS
        kept = text[:REJECT_MASK_CHARS]
        status = STORED
        if self.mode == "patterns":
            try:
                event: Event = {"text": kept}
                for step in self._scrub:
                    event = step(event, {})
                kept = event["text"]
            except Exception:  # noqa: BLE001 - a mask that fails hides nothing
                return None, WITHHELD, False
            if type(kept) is not str:
                return None, WITHHELD, False
            status = MASKED
            if longer:
                kept = kept[:max(0, len(kept) - REJECT_TAIL_CHARS)]
        data = kept.encode("utf-8", "replace")
        if len(data) > limit:
            data, longer = data[:limit], True
        return data.decode("utf-8", "ignore"), status, longer


def _signature(specs: Sequence[Dict[str, Any]]) -> str:
    import hashlib
    text = json.dumps(specs, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


# -- preview -------------------------------------------------------------------------

PREVIEW_METADATA = {"rule_id": "preview", "rule": "Preview", "index": "preview",
                    "key": "preview/sample.json"}
MAX_PREVIEW_EVENTS = 100


def _leaves(event: Event) -> Dict[str, Any]:
    """`{dotted path: value}` for every value of an event, copied so that a later
    change to the event does not change it."""
    return {".".join(path): _clone(value) for path, value in iter_leaf_paths(event)}


def _difference(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    added = {path: value for path, value in after.items() if path not in before}
    removed = {path: value for path, value in before.items() if path not in after}
    changed = {path: {"from": before[path], "to": value} for path, value in after.items()
               if path in before and (before[path] != value
                                      or type(before[path]) is not type(value))}
    return {"added": added, "removed": removed, "changed": changed}


def preview_steps(steps: Sequence[Dict[str, Any]], sample_events: Sequence[Event],
                  source: Any = None, metadata: Optional[Dict[str, Any]] = None,
                  allow_python: bool = False, tables: Any = None,
                  allow_files: bool = True) -> List[Dict[str, Any]]:
    """Run steps over sample events and say what each step did to each event.

    steps: step dicts, as for `compile_steps` (raises TransformError the same way).
    sample_events: up to 100 events; they are copied, never changed.

    Returns one entry per sample event:

        {"input": {...},                the event as given
         "output": [{...}, ...],        the events that come out (none when dropped)
         "dropped": false,
         "steps": [
            {"step": 1, "type": "parse_kv", "events_in": 1, "events_out": 1,
             "changes": [{"event": 0, "added": {"user": "alice"}, "removed": {},
                          "changed": {"status": {"from": "200", "to": 200}}}]},
            {"step": 2, "type": "drop", "events_in": 1, "events_out": 0,
             "changes": [{"event": 0, "dropped": true}]}]}

    `added`, `removed` and `changed` are keyed by dotted field path. A step that fans an
    event out reports `"fanned_out": n` with one difference per new event under
    `children`. A step that raised reports `"error"` and leaves the event as it was. A
    step with nothing to do reports `"skipped": true`. Steps after a drop are listed
    with no changes.
    """
    try:
        return _preview(steps, sample_events, source, metadata, allow_python, tables,
                        allow_files)
    except RecursionError:
        raise TransformError("a sample event is nested too deeply to preview")


def _preview(steps: Sequence[Dict[str, Any]], sample_events: Sequence[Event], source: Any,
             metadata: Optional[Dict[str, Any]], allow_python: bool, tables: Any,
             allow_files: bool) -> List[Dict[str, Any]]:
    from trailgrep.core import rename_reserved
    context = StepContext(source, tables, allow_python, allow_files)
    compiled = _compile(steps, context)
    if isinstance(sample_events, dict) or not isinstance(sample_events, (list, tuple)):
        raise TransformError("sample events must be a list of objects")
    information = dict(PREVIEW_METADATA if metadata is None else metadata)
    report: List[Dict[str, Any]] = []
    for sample in list(sample_events)[:MAX_PREVIEW_EVENTS]:
        if not isinstance(sample, dict):
            raise TransformError("a sample event must be an object, not %s"
                                 % (type(sample).__name__,))
        current: List[Event] = [rename_reserved(_clone(sample))]
        trace: List[Dict[str, Any]] = []
        for number, kind, step in compiled:
            entry: Dict[str, Any] = {"step": number, "type": kind, "events_in": len(current),
                                     "changes": []}
            if step is None:
                entry["skipped"] = True
                entry["events_out"] = len(current)
                trace.append(entry)
                continue
            following: List[Event] = []
            for position, event in enumerate(current):
                before = _leaves(event)
                change: Dict[str, Any] = {"event": position}
                try:
                    result = step(event, information)
                except Exception as err:  # noqa: BLE001 - shown to the person previewing
                    change["error"] = "%s: %s" % (type(err).__name__, err)
                    following.append(event)
                    entry["changes"].append(change)
                    continue
                if result is None:
                    change["dropped"] = True
                elif type(result) is list:
                    change["fanned_out"] = len(result)
                    change["children"] = [_difference(before, _leaves(child))
                                          for child in result]
                    following.extend(result)
                else:
                    change.update(_difference(before, _leaves(result)))
                    following.append(result)
                entry["changes"].append(change)
            current = following
            entry["events_out"] = len(current)
            trace.append(entry)
        report.append({"input": _clone(sample), "output": current, "dropped": not current,
                       "steps": trace})
    return report
