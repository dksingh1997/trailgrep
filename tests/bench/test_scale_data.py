"""Checks for the alternative scale workload, independent of the fixed CloudTrail gate."""

import gzip
import hashlib
import io
import json

import pytest

from bench.harness import scale_data as data
from trailgrep.objstore import LocalStore


@pytest.mark.parametrize("url", [
    "az://test/run/raw", "gs://test/run/raw/", "s3://test/fleet/run/raw",
])
def test_external_cloud_data_requires_explicit_opt_in(url):
    data.require_destination({"origin": "synthetic"}, url)
    with pytest.raises(ValueError, match="allow-external-upload"):
        data.require_destination({"origin": "external"}, url)
    data.require_destination({"origin": "external"}, url, allow_external=True)


@pytest.mark.parametrize("url", [
    "az://test", "az://test/raw", "az://test/run/raw?token=secret",
    "s3://test/run/../raw", "file://host/run/raw", "https://test/run/raw",
])
def test_only_isolated_raw_prefixes_are_allowed(url):
    with pytest.raises(ValueError, match="dedicated"):
        data.require_destination({"origin": "synthetic"}, url)


@pytest.mark.parametrize("opts", [
    {}, {"gb": 0}, {"gb": float("nan")}, {"gb": float("inf")},
    {"gb": -1}, {"gb": 1, "source": "input"}, {"gb": 1, "workers": 0},
    {"gb": 1, "workers": 65}, {"gb": 1, "file_mb": 65}, {"gb": 1000, "file_mb": 0.1},
])
def test_invalid_size_rejected_before_writing(opts, monkeypatch):
    monkeypatch.setattr(data.Path, "mkdir", lambda *a, **k: pytest.fail("unexpected write"))
    with pytest.raises(ValueError):
        data.prepare("invalid", **opts)


@pytest.mark.parametrize("source", [
    '{"a":0,"a":1}', 'null', '[{},]', '{"Records":[{},]}',
    '[{"id":0}{"id":1}]', '{"Records":[{"id":0}]', '{"Records":[', '{}{}',
    '{"Records":[{"id":0}]} extra', '[{}', '[] []', '{"id":',
])
def test_invalid_input_cannot_silently_produce_a_smaller_reference(source):
    with pytest.raises(ValueError):
        list(data._objects(io.StringIO(source)))


def test_external_objects_across_buffer_boundaries():
    value = "x" * (256 * 1024)
    records = [{"id": 1, "field": value}, {"id": 2}]
    for source in (json.dumps(records), json.dumps({"Records": records}),
                   "\n".join(map(json.dumps, records))):
        assert list(data._objects(io.StringIO(source))) == records


def test_reproducible_across_workers_and_replay(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    m = data.prepare(a, gb=0.00004, file_mb=0.004, seed=4)
    assert m == data.prepare(b, gb=0.00004, file_mb=0.004, seed=4, workers=2)
    assert m == data.load_manifest(a)
    assert 40000 <= m["raw_bytes"] < 40000 + data.MAX_SYNTHETIC
    with pytest.raises(FileExistsError):
        data.prepare(a, gb=0.00004)
    position = 0
    with (a / "hashes.bin").open("rb") as fingerprints:
        for item in m["files"]:
            assert item["start"] == position
            body = gzip.decompress((a / "raw" / item["key"]).read_bytes())
            assert item["raw_bytes"] == len(body) <= 4000
            assert hashlib.sha256(body).hexdigest() == item["sha256"]
            for line in body.splitlines():
                row = json.loads(line)
                assert row["lab_id"] == position
                assert row["lab_group"] == f"g{position % 16:02d}"
                assert hashlib.sha256(line).digest() == fingerprints.read(32)
                position += 1
        assert not fingerprints.read(1)
    assert position == m["rows"]
    target = tmp_path / "remote" / "raw"
    store = LocalStore(str(target))
    assert data.stage_file(a, store, m["files"][0]) is True
    assert data.stage_file(a, store, m["files"][0]) is False
    with pytest.raises(ValueError, match="Missing"):
        data.run("verify", a, target.as_uri())
    assert data.run("stage", a, target.as_uri())["reused"] == 1
    assert data.run("verify", a, target.as_uri())["verified_files"] == len(m["files"])
    assert data.run("stage", a, target.as_uri())["reused"] == len(m["files"])


def test_external_tree_wrapped_without_shadowing_ids(tmp_path):
    source, root = tmp_path / "input", tmp_path / "out"
    source.mkdir()
    (source / "a.ndjson").write_text('{"lab_id":100}\n{"value":"東京"}\n', encoding="utf-8")
    (source / "b.json.gz").write_bytes(gzip.compress(
        b'{"Records":[{"nested":{"stamp":"2026-01-02T05:00:00.00000Z"}}]}'))
    m = data.prepare(root, source=source)
    assert m["rows"] == 3 and m["origin"] == "external"
    rows = [json.loads(line) for line in gzip.decompress(
        (root / "raw" / m["files"][0]["key"]).read_bytes()).splitlines()]
    assert rows[0]["lab_id"] == 0 and rows[0]["payload"] == {"lab_id": 100}
    assert rows[1]["payload"]["value"] == "東京"
    assert rows[2]["payload"]["nested"]["stamp"] == "2026-01-02T05:00:00Z"
    with pytest.raises(ValueError, match="outside"):
        data.prepare(source / "out", source=source)
    with pytest.raises(ValueError, match="allow-external-upload"):
        data.run("stage", root, "az://test/unique/raw")


def test_no_overwrite_on_conflict_or_damaged_reference(tmp_path):
    root, target = tmp_path / "out", tmp_path / "remote" / "raw"
    m = data.prepare(root, gb=0.00001)
    item = m["files"][0]
    store = LocalStore(str(target))
    previous = b"x" * item["gzip_bytes"]
    store.put(item["key"], previous)
    with pytest.raises(ValueError, match="SHA-256"):
        data.stage_file(root, store, item)
    with pytest.raises(ValueError, match="SHA-256"):
        data.run("stage", root, target.as_uri())
    assert (target / item["key"]).read_bytes() == previous
    (root / "hashes.bin").write_bytes(b"x" * (32 * m["rows"]))
    with pytest.raises(ValueError, match="Reference SHA-256"):
        data.run("verify", root, target.as_uri())
    (root / "manifest.json").write_text("{}")
    with pytest.raises(ValueError, match="Manifest SHA-256"):
        data.load_manifest(root)


def test_reject_truncated_input_and_symlink(tmp_path):
    source = tmp_path / "source.json.gz"
    source.write_bytes(gzip.compress(b'{"Records":[{}]}')[:-3])
    root = tmp_path / "out"
    with pytest.raises(EOFError):
        data.prepare(root, source=source)
    assert not (root / "manifest.sha256").exists()
    link = tmp_path / "linked.json.gz"
    link.symlink_to(source)
    with pytest.raises(ValueError, match="Symlink"):
        data.prepare(tmp_path / "second", source=link)
