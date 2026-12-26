"""Compliance evidence packs.

A pack maps the controls of a framework to evidence: queries over your logs and facts
the product knows about itself (retention, roles, the audit trail of rule changes,
which enabled rules watch for what, gaps in log collection). Building a pack for a
period gives an evidence report as HTML or JSON.

    from trailgrep.compliance import load_packs, get_pack
    from trailgrep.compliance.service import create

The report is evidence that supports an audit. It is never a statement that anyone is
compliant: see `trailgrep.compliance.evidence.STATEMENT`.
"""

from .packs import PackError, UnknownPack, get_pack, load_packs, pack_ids

__all__ = ["PackError", "UnknownPack", "get_pack", "load_packs", "pack_ids"]
