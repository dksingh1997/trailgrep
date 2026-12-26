"""Ingest: read objects from storage, turn them into events and send them to the engine.

    formats     decompression and parsers (bytes -> records)
    transforms  declarative steps (record -> record)
    pipeline    IndexRule and process_object (object -> finished events)
    state       which objects are done
    runner      IngestRunner: run_once, backfill and watch
    push        PushBuffer: pushed events -> objects in storage
"""

from .formats import FormatError, ParseStats, open_decompressed, parse_records, read_records
from .pipeline import (
    CompiledRule,
    IndexRule,
    ObjectError,
    ObjectStats,
    compile_rule,
    object_records,
    process_object,
)
from .push import PushBuffer, object_key
from .runner import IngestRunner, ObjectResult, RunAborted, Totals, ingest_object
from .state import DONE, FAILED, PARTIAL, FileRecord, FileState, MemoryFileState, SqliteFileState
from .transforms import TransformError, apply_steps, compile_steps, make_time_extractor

__all__ = [
    "DONE", "FAILED", "PARTIAL", "CompiledRule", "FileRecord", "FileState", "FormatError",
    "IndexRule", "IngestRunner", "MemoryFileState", "ObjectError", "ObjectResult",
    "ObjectStats", "ParseStats", "PushBuffer", "RunAborted", "SqliteFileState", "Totals",
    "TransformError", "apply_steps", "compile_rule", "compile_steps", "ingest_object",
    "make_time_extractor", "object_key", "object_records", "open_decompressed",
    "parse_records",
    "process_object", "read_records",
]
