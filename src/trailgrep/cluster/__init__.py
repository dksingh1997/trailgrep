"""More than one machine on one index of the chunk engine.

A deployment of this kind has three roles, and each is a process of this package:

    trailgrep serve            the server: API, web app, rules. It plans every search.
    trailgrep node search      a reader: reads the chunks of a search for the server.
    trailgrep node ingest      a writer: reads raw log objects and writes segments.

They share one thing, the place the index is kept in (a bucket, or a folder every
machine sees). There is no other service between them:

- Writers find their work in the source bucket and share it out with leases, small
  objects next to the index (`lease.py`, `ingestnode.py`). Any number can be started
  with the same command; one that stops gives its share up, and the share of one that
  dies is taken over when its lease has run out.
- Readers hold no state but a cache. The server is told their addresses, splits the
  chunks of a search among them and puts their answers together (`searchnode.py`,
  `remotefan.py`). The chunks of a reader that does not answer are read by another
  one, or by the server itself, so a search gives the same answer with any number of
  them, none included.

Requests between the server and the readers are signed with a key all of them are
given (`signing.py`). `docs/spec/cluster.md` has the design and its limits.
"""

__all__ = ["KEY_VARIABLE", "NODES_VARIABLE"]

#: The key the server and the search nodes sign their requests and answers with.
KEY_VARIABLE = "TRAILGREP_CLUSTER_KEY"
#: The addresses of the search nodes, for the process that plans searches.
NODES_VARIABLE = "TRAILGREP_CHUNK_SEARCH_NODES"
