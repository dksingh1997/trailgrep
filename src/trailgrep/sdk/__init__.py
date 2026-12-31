"""The Python SDK: a client of the Trailgrep API that needs only the standard library.

    from trailgrep.sdk import Client, ApiError

    client = Client("http://127.0.0.1:8280", api_key="tgk_...")
    for row in client.query("_type=aws:cloudtrail | stats count() by eventName", start="-1h"):
        print(row)

`Client` talks HTTP by default. `LocalTransport(app)` runs the same calls against an app
in this process, with no server and no socket; a test passes its own transport callable.
`Rows` is what a query returns (a list with `meta`, `more`, `partial` and `indexes`),
`JobRows` what `query_iter` returns (the rows of a background query one at a time, with
`more`, `partial`, `notes` and `meta` once it has ended) and `Export` what an export
returns (bytes with `more`, `note`, `row_cap` and `partial`). A result the server marks
`partial` was made from part of the events that match: the query helpers raise
`ApiError` with the code `incomplete_result` for it unless `allow_partial=True` is passed.
"""

from .client import DEFAULT_API_URL, Client, Export, JobRows, Rows
from .errors import ApiError
from .transport import LocalTransport, Transport, UrllibTransport, encode_query

__all__ = ["Client", "Rows", "JobRows", "Export", "ApiError", "Transport", "UrllibTransport",
           "LocalTransport", "encode_query", "DEFAULT_API_URL"]
