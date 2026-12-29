"""Keep the last ingest publication identity with each part's chunk index.

A job may live in a different store from its index. A checkpoint in the job
alone cannot distinguish a fresh start from a partial restore, or detect two
copies of the same index taken at different times. Keep a small, independent
record under the physical index, outside the tree holding the job. Its value
is the job epoch and a unique segment ID, unaffected by compaction or expiry.

Order matters. The checkpoint containing an unresolved receipt is durable
first, then this record, then the engine can publish the segment. Before the
receipt is settled the checkpoint describes *both* the last publication and
the one in flight. Its index record starts with "pending/". The existing
receipt protocol decides whether to advance the offsets. Clear the pending
prefix before saving the settled offsets, so a pre-receipt index cannot
satisfy a checkpoint from after that exact same receipt.

Generations fence delayed writes. Only the current holder writes its key and
a late PUT from an earlier holder cannot replace a newer holder's record.
"""

from __future__ import annotations

from typing import Any, List, Optional

from ..objstore import LocalStore, read_current


class IndexProgress:
    def __init__(self, store: Any, prefix: str):
        self.store = store
        self.prefix = prefix

    @classmethod
    def for_job(cls, engine: Any, index: str, uid: Optional[str], job: str
                ) -> Optional["IndexProgress"]:
        if not uid or getattr(engine, "name", None) != "chunk":
            return None
        from ..engine import engine_index_id
        from ..engine.chunk.commit import tag_of

        bucket = getattr(engine, "bucket", None)
        if bucket is not None:
            store = bucket.store
        elif getattr(engine, "root", None):
            store = LocalStore(engine.root)
        else:
            return None
        # A job name may itself contain dots. The prefix must match only this job.
        prefix = "%s/ingested.%s.%s." % (engine_index_id(index), tag_of(uid), job.encode().hex())
        return cls(store, prefix)

    def keys(self, part: str = "") -> List[str]:
        return sorted(info.key for info in self.store.list(self.prefix + part))

    def current(self, keys: List[str]) -> Optional[bytes]:
        return read_current(self.store, keys[-1]) if keys else None

    def advance(self, generation: str, value: bytes, prior: List[str]) -> None:
        key = self.prefix + generation
        self.store.put(key, value)
        for old in prior:
            if old < key:
                try:
                    self.store.delete(old)
                except OSError:
                    pass  # a lower generation can only waste space
        prior.clear()

    def forget(self) -> None:
        for key in self.keys():
            self.store.delete(key)
