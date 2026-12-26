"""From a stored index rule (or a draft of one) to something the ingest pipeline runs.

One place decides how the user's choices become an `IndexRule`, so the preview, the
live ingest and a backfill always parse a file the same way.

Transforms: the user's steps run first and the source type's normalisation runs last,
unless the user placed a `normalize` step themselves. Normalising last means a parse
step can supply the fields it reads and a redact step also covers the values it copies
into `ecs`. No transforms at all means "what the source type does by default".
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional

from trailgrep.ingest import CompiledRule, FormatError, IndexRule, TransformError, compile_rule
from trailgrep.ingest.formats import COMPRESSIONS, FORMATS
from trailgrep.ingest.transforms import compile_steps
from trailgrep.sources import get_source

from .errors import bad

#: Collect buffers are gzipped NDJSON objects; this is their key pattern and format.
BUFFER_KEY_REGEX = r"\.ndjson\.gz$"
BUFFER_FORMAT = "jsonl"
BUFFER_COMPRESSION = "gzip"


def collect_prefix(collect_rule_id: str) -> str:
    """Where a collect rule's buffers are written in the system object store."""
    return "collect/%s/" % (collect_rule_id,)


def effective_steps(transforms: Any) -> Optional[List[Dict[str, Any]]]:
    """The steps the pipeline runs for a rule's `transforms`. None means the default."""
    if transforms is None:
        return None
    if not isinstance(transforms, list) or any(not isinstance(step, dict)
                                               for step in transforms):
        raise bad("`transforms` must be a list of step objects, each with a `type`, for "
                  "example [{\"type\": \"drop_fields\", \"fields\": [\"debug\"]}].",
                  field="transforms")
    if not transforms:
        return None
    if any(step.get("type") == "normalize" for step in transforms):
        return list(transforms)
    return list(transforms) + [{"type": "normalize"}]


def check_choices(body: Mapping[str, Any]) -> None:
    """Refuse an unknown format, compression or key regex with a sentence."""
    fmt = body.get("format")
    if fmt is not None and fmt not in FORMATS:
        raise bad("`format` must be one of %s. Leave it out to use the source type's own "
                  "format." % (", ".join(FORMATS),), field="format")
    compression = body.get("compression")
    if compression is not None and compression not in COMPRESSIONS:
        raise bad("`compression` must be one of %s. `auto` looks at the first bytes of "
                  "each file." % (", ".join(COMPRESSIONS),), field="compression")
    regex = body.get("key_regex")
    if regex is not None:
        try:
            re.compile(str(regex))
        except re.error as err:
            raise bad("`key_regex` is not a valid regular expression: %s. Leave it out to "
                      "use the source type's own key pattern." % (err,), field="key_regex")
    prefix = body.get("prefix")
    if prefix is not None and not isinstance(prefix, str):
        raise bad("`prefix` must be text, for example AWSLogs/.", field="prefix")


def build_rule(rule_id: str, body: Mapping[str, Any]) -> IndexRule:
    """The pipeline's `IndexRule` for a stored index rule body or a draft."""
    check_choices(body)
    return IndexRule(
        id=rule_id, name=str(body.get("name") or rule_id),
        index=str(body.get("index") or "preview"),
        source_type=str(body.get("source_type") or ""),
        prefix=str(body.get("prefix") or ""),
        key_regex=body.get("key_regex"), compression=body.get("compression"),
        format=body.get("format"),
        steps=effective_steps(body.get("transforms", body.get("steps"))))


def compile_checked(rule: IndexRule) -> CompiledRule:
    """Compile a rule the way ingest does, turning a mistake into a 400 with the fix.

    Steps that arrive through the API may not run Python or read a file by path.
    """
    try:
        if rule.steps is not None:
            compile_steps(rule.steps, get_source(rule.source_type), allow_python=False,
                          allow_files=False)
        return compile_rule(rule)
    except TransformError as err:
        raise bad("A transform step cannot be used: %s. Correct that step and try again."
                  % (str(err).rstrip("."),), field="transforms")
    except FormatError as err:
        raise bad("%s. Choose another format or compression." % (str(err).rstrip("."),),
                  field="format")


__all__ = ["BUFFER_COMPRESSION", "BUFFER_FORMAT", "BUFFER_KEY_REGEX", "build_rule",
           "check_choices", "collect_prefix", "compile_checked", "effective_steps"]
