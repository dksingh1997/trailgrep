"""The scale reference is independent of physical order and of how files are batched."""

import hashlib
import json
import tempfile

import pytest

from bench.harness import scale_audit
from trailgrep.core.timeutil import event_id
from trailgrep.engine import open_engine

KEY = "part-00000000.jsonl.gz"
STAMP = "2026-12-20T10:00:00Z"


def _envelope(i):
    return {"lab_id": i, "lab_group": "g%02d" % (i % 16), "@timestamp": STAMP,
            "payload": {"order": [None, True, "東京", {"_file": "embedded"}], "n": i}}


def _row(i):
    return dict(_envelope(i), _file=KEY, _id=event_id(KEY, i),
                _type="custom:json", _time=STAMP)


def _oracle(monkeypatch, root, rows=4):
    # Construct the expected bytes without the generator or audit implementation.
    encoded = [json.dumps(_envelope(i), ensure_ascii=False, sort_keys=True,
                          separators=(",", ":")).encode() for i in range(rows)]
    sidecar = b"".join(hashlib.sha256(row).digest() for row in encoded)
    (root / "hashes.bin").write_bytes(sidecar)
    manifest = {"rows": rows, "hashes_sha256": hashlib.sha256(sidecar).hexdigest(),
                "manifest_sha256": "a" * 64,
                "files": [{"key": KEY, "start": 0, "rows": rows}]}
    monkeypatch.setattr(scale_audit, "load_manifest", lambda _: manifest)


def _index(root, groups, compact=False):
    url = str(root / "index")
    engine = open_engine("chunk", url, scan_workers=0)
    try:
        engine.create_index("scale")
        for rows in groups:
            assert engine.ingest("scale", rows)["ingested"] == len(rows)
        if compact:
            engine.compact("scale")
    finally:
        engine.close()
    return url


@pytest.mark.parametrize("compact", [False, True])
def test_audit_checks_all_rows_even_out_of_order(monkeypatch, tmp_path, compact):
    _oracle(monkeypatch, tmp_path)
    monkeypatch.setattr(scale_audit, "_PAGE", 32)
    monkeypatch.setattr(scale_audit, "_PAGES", 1)
    url = _index(tmp_path, [[_row(3), _row(1)], [_row(2), _row(0)]], compact)
    folder = tmp_path / "scratch"
    folder.mkdir()
    result = scale_audit.audit(url, "scale", tmp_path, scratch=folder)
    assert not list(folder.iterdir())
    assert result["ok"] and result["events"] == result["expected"] == 4
    assert result["unresolved"] == 0 and result["manifest_sha256"] == "a" * 64
    for name in ("wrong_origin", "missing", "extra", "duplicates", "changed"):
        assert result[name] == 0


def test_even_correct_count_cannot_hide_loss_duplicate_or_payload_change(monkeypatch, tmp_path):
    _oracle(monkeypatch, tmp_path)
    changed = _row(1)
    changed["payload"]["order"][-1]["_file"] = "edited"
    moved = dict(_row(3), _id=event_id(KEY, 0))
    url = _index(tmp_path, [[_row(0), changed], [_row(0), moved]])
    result = scale_audit.audit(url, "scale", tmp_path)
    assert not result["ok"] and result["expected"] == result["events"] == 4
    assert result["extra"] == result["duplicates"] == result["missing"] == 1
    assert result["changed"] == result["wrong_origin"] == 1


def test_out_of_range_and_malformed_ids_are_extras(monkeypatch, tmp_path):
    _oracle(monkeypatch, tmp_path)
    bad = [dict(_row(1), lab_id=value) for value in (False, -1, 4, "1", None)]
    url = _index(tmp_path, [[_row(i) for i in range(4)], bad])
    result = scale_audit.audit(url, "scale", tmp_path)
    assert not result["ok"]
    assert result["extra"] == len(bad)
    assert result["duplicates"] == result["missing"] == 0


def test_changed_file_key_invalidates_an_otherwise_exact_match(monkeypatch, tmp_path):
    _oracle(monkeypatch, tmp_path)
    url = _index(tmp_path, [[dict(_row(i), _file="wrong.jsonl.gz") for i in range(4)]])
    result = scale_audit.audit(url, "scale", tmp_path)
    assert not result["ok"] and result["wrong_origin"] == 4 and result["changed"] == 0


def test_long_value_metadata_is_excluded_only_at_top_level():
    original = {"payload": {"_long": "embedded"}}
    with_hint = dict(original, _long=["payload._long"])
    assert scale_audit._fingerprint(original) == scale_audit._fingerprint(with_hint)
    assert scale_audit._fingerprint(original) != scale_audit._fingerprint({"payload": {}})


@pytest.mark.parametrize("body", [b"", b"x" * 128])
def test_damaged_hash_reference_fails_without_opening_index(monkeypatch, tmp_path, body, capsys):
    _oracle(monkeypatch, tmp_path)
    (tmp_path / "hashes.bin").write_bytes(body)
    with pytest.raises(ValueError, match="reference hashes|checksum"):
        scale_audit.audit("unused", "scale", tmp_path)
    assert scale_audit.main(["--engine-url", "private-input", "--index", "scale",
                             "--oracle", str(tmp_path)]) == 2
    assert json.loads(capsys.readouterr().out) == {"ok": False, "error": "ValueError"}


def test_bitmap_eviction_does_not_forget_prior_rows(monkeypatch):
    monkeypatch.setattr(scale_audit, "_PAGE", 32)
    monkeypatch.setattr(scale_audit, "_PAGES", 1)
    with tempfile.TemporaryFile() as stream:
        seen = scale_audit._Seen(stream, 778)
        order = [777, 0, 1, 255, 256, 769, 512, 774]
        for identity in order:
            assert seen.add(identity)
            assert len(seen.pages) <= 1
        for identity in order:
            assert not seen.add(identity)
