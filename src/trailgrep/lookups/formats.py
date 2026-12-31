"""Checking an uploaded table before it is stored.

Three body formats are accepted: `csv` (a header row, then rows), `jsonl` (one JSON object
per line) and `json` (one JSON array of objects, stored as JSON lines). The table itself is
read by `trailgrep.enrich.tables`; this module only decides whether a body may become a table
and says why not in plain words:

- size: at most `max_bytes` (200 MB);
- encoding: UTF-8 (a byte order mark is allowed);
- header (CSV): a first line that names every column, each name once;
- row width (CSV): every row has exactly as many values as the header has columns.
"""

import codecs
import csv
import io
import json
import re
from typing import Any, Dict, List, Optional, Tuple

from trailgrep.core import jsondepth
from trailgrep.enrich.tables import LookupTableError, read_csv, read_jsonl

from .errors import LookupsError

FORMATS = ("csv", "jsonl", "json")
KEY_TYPES = ("exact", "ci", "cidr")
MAX_BYTES = 200 * 1024 * 1024
NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_ALIASES = {"ndjson": "jsonl", "jsonlines": "jsonl", "json-lines": "jsonl", "array": "json"}
_CONTENT_TYPES = {
    "text/csv": "csv", "application/csv": "csv",
    "application/x-ndjson": "jsonl", "application/ndjson": "jsonl",
    "application/jsonl": "jsonl", "application/x-jsonlines": "jsonl",
    "application/jsonlines": "jsonl", "application/json": "json",
}
_BOM = b"\xef\xbb\xbf"
_CHUNK = 1024 * 1024

Row = Dict[str, str]


def check_name(name: Any) -> str:
    if not isinstance(name, str) or not NAME.match(name):
        raise LookupsError.invalid(
            "A lookup table name starts with a letter and has only letters, digits, _ and -, "
            "at most 64 characters. %r is not one." % (name,), field="name")
    return name


def check_key_type(key_type: Any) -> Optional[str]:
    if key_type is None or key_type == "":
        return None
    if key_type not in KEY_TYPES:
        raise LookupsError.invalid(
            "The key type must be exact, ci (ignore case) or cidr (IP networks), not %r."
            % (key_type,), field="key_type")
    return key_type


def megabytes(count: int) -> str:
    return "%.1f MB" % (count / 1048576.0)


def check_size(size: int, max_bytes: int = MAX_BYTES) -> None:
    if size > max_bytes:
        raise LookupsError(413, "lookup_table_too_large",
                           "The table is %s; a lookup table may be at most %s. Remove rows or "
                           "columns you do not need." % (megabytes(size), megabytes(max_bytes)),
                           size_bytes=size, max_bytes=max_bytes)
    if size == 0:
        raise LookupsError.invalid("The request body is empty. Send the table as CSV, JSON "
                                   "lines or a JSON array of objects.")


def check_utf8(data: bytes) -> None:
    """Refuse a body that is not UTF-8, naming the first bad byte."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    for start in range(0, len(data), _CHUNK):
        chunk = data[start:start + _CHUNK]
        try:
            decoder.decode(chunk, final=start + _CHUNK >= len(data))
        except UnicodeDecodeError as err:
            raise LookupsError.invalid(
                "The table is not UTF-8 text (near byte %d). Save the file as UTF-8 and "
                "upload it again." % (start + err.start,), field="body")
    if b"\x00" in data[:_CHUNK]:
        raise LookupsError.invalid("The table contains zero bytes, so it is not a text file. "
                                   "Send CSV, JSON lines or a JSON array.", field="body")


def detect_format(data: bytes, content_type: Optional[str] = None,
                  format: Optional[str] = None) -> str:
    """`csv`, `jsonl` or `json`: what the caller said, else the content type, else a look
    at the first character."""
    if format:
        chosen = _ALIASES.get(str(format).lower(), str(format).lower())
        if chosen not in FORMATS:
            raise LookupsError.invalid("The format must be csv, jsonl or json, not %r."
                                       % (format,), field="format")
        return chosen
    declared = _CONTENT_TYPES.get((content_type or "").split(";", 1)[0].strip().lower())
    head = data[:512].lstrip(_BOM + b" \t\r\n")
    if declared == "json" and head[:1] != b"[":
        return "jsonl" if head[:1] == b"{" else "json"
    if declared:
        return declared
    if head[:1] == b"[":
        return "json"
    if head[:1] == b"{":
        return "jsonl"
    return "csv"


def check_csv(data: bytes) -> List[str]:
    """Check the header and the width of every row. Returns the column names."""
    text = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8-sig", newline="")
    reader = csv.reader(text, strict=True)
    try:
        header = [cell.strip() for cell in next(reader, [])]
        if not header or all(not cell for cell in header):
            raise LookupsError.invalid("The CSV has no header row. The first line must name "
                                       "the columns, for example: ip,owner,team", field="body")
        seen = set()
        for number, cell in enumerate(header, 1):
            if not cell:
                raise LookupsError.invalid("Column %d in the header row has no name. Name "
                                           "every column." % number, field="body")
            if cell in seen:
                raise LookupsError.invalid("The header row names the column %r twice. Column "
                                           "names must differ." % (cell,), field="body")
            seen.add(cell)
        width = len(header)
        for cells in reader:
            if not cells or (len(cells) == 1 and not cells[0].strip()):
                continue  # a blank line
            if len(cells) != width:
                raise LookupsError.invalid(
                    "Line %d has %d values but the header has %d columns. Every row needs "
                    "one value per column; put quotes around a value that contains a comma."
                    % (reader.line_num, len(cells), width), field="body", line=reader.line_num)
    except csv.Error as err:
        raise LookupsError.invalid("Line %d is not valid CSV: %s." % (reader.line_num, err),
                                   field="body", line=reader.line_num)
    finally:
        text.detach()
    return header


def array_to_lines(data: bytes) -> bytes:
    """Turn a JSON array of objects into JSON lines."""
    try:
        value = jsondepth.loads(data.decode("utf-8-sig"))
    except ValueError as err:
        raise LookupsError.invalid("The JSON does not parse: %s." % (err,), field="body")
    except RecursionError:      # not a ValueError; without this it is a 500 and a trace
        raise LookupsError.invalid("The JSON is nested too deep to read. A table is a flat "
                                   "array of objects, one object per row.", field="body")
    if not isinstance(value, list):
        raise LookupsError.invalid("A JSON table is an array of objects, one object per row: "
                                   "[{\"ip\": \"198.51.100.7\", \"owner\": \"ana\"}].",
                                   field="body")
    return rows_to_lines(value)


def rows_to_lines(rows: List[Any]) -> bytes:
    lines = []
    for number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise LookupsError.invalid("Row %d is not a JSON object. Every row must be an "
                                       "object such as {\"ip\": \"198.51.100.7\"}." % number,
                                       field="body", row=number)
        lines.append(json.dumps(row, separators=(",", ":"), ensure_ascii=False))
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")


def prepare(data: bytes, format: str, max_bytes: int = MAX_BYTES) -> Tuple[str, bytes]:
    """Check a body and return `(kind, bytes to store)`; kind is `csv` or `jsonl`."""
    check_size(len(data), max_bytes)
    check_utf8(data)
    if format == "csv":
        check_csv(data)
        return "csv", data
    if format == "json":
        data = array_to_lines(data)
    if not data.strip():
        raise LookupsError.invalid("The table has no rows. Send at least one object.",
                                   field="body")
    check_size(len(data), max_bytes)
    return "jsonl", data


def plain(err: Exception, name: str) -> LookupsError:
    """A `LookupTableError` from the table reader as an API error in plain words."""
    text = str(err)
    prefix = "lookup table %s" % name
    if text.startswith(prefix + ": "):
        text = text[len(prefix) + 2:]
    elif text.startswith(prefix + " "):
        text = "The table" + text[len(prefix):]
    text = text[:1].upper() + text[1:]
    if not text.endswith("."):
        text += "."
    return LookupsError.invalid(text, field="body")


def parse_rows(data: bytes, format: str, name: str,
               max_bytes: int = MAX_BYTES) -> Tuple[List[str], List[Row]]:
    """The columns and rows of a body, read by the table reader after the checks."""
    kind, payload = prepare(data, format, max_bytes)
    try:
        return (read_csv if kind == "csv" else read_jsonl)(io.BytesIO(payload), name)
    except LookupTableError as err:
        raise plain(err, name)


def appended(existing: bytes, kind: str, columns: List[str], new_columns: List[str],
             rows: List[Row]) -> bytes:
    """The table's file with `rows` added at the end.

    A CSV table keeps its columns: a new row may leave columns out but may not bring a
    column the table does not have. A JSON lines table takes any columns.
    """
    base = existing if not existing or existing.endswith(b"\n") else existing + b"\n"
    if kind == "csv":
        unknown = [column for column in new_columns if column not in columns]
        if unknown:
            raise LookupsError.invalid(
                "The table has no column %s. Its columns are: %s. Replace the table to change "
                "its columns." % (", ".join(unknown), ", ".join(columns)), field="body")
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        for row in rows:
            writer.writerow([row.get(column, "") for column in columns])
        return base + out.getvalue().encode("utf-8")
    return base + rows_to_lines(rows)  # type: ignore[arg-type]
