"""Local stand-ins only. No cloud credentials, clients or datasets needed."""

import gzip
import hashlib
import io
import json

import pytest

from bench.harness import cloud_data as cloud
from trailgrep.objstore import LocalStore

URL = "s3://testing/tg/run-123/raw/"


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    raw, oracle = tmp_path / "raw", tmp_path / "oracle"
    oracle.mkdir()
    records = []
    for i in range(2):
        key = "copy-%02d/events.json.gz" % i
        path = raw / key
        path.parent.mkdir(parents=True)
        body = bytes([65 + i]) * 4096
        packed = gzip.compress(body, mtime=0)
        path.write_bytes(packed)
        records.append([key, 1, len(packed), hashlib.sha256(body).hexdigest()])
    manifest = {"files": records, "gzip_bytes": sum(r[2] for r in records),
                "rows": 2, "raw_bytes": 8192}
    (oracle / "manifest.json").write_text(json.dumps(manifest))
    store = LocalStore(str(tmp_path / "remote"))
    monkeypatch.setattr(cloud, "EXPECTED", (2, 2, 8192))
    monkeypatch.setattr(cloud, "open_store", lambda _: store)
    monkeypatch.setattr(cloud.time, "sleep", lambda _: None)
    return raw, oracle, store


@pytest.mark.parametrize("url", [URL, "gs://testing/run-123/raw", "az://testing/run-123/raw/"])
def test_resume_only_creates_missing_keys_and_verify_is_read_only(corpus, url, monkeypatch):
    raw, oracle, store = corpus
    key = "copy-00/events.json.gz"
    store.put(key, (raw / key).read_bytes())
    original = list(store.list())[0]
    with pytest.raises(cloud.Failure, match="missing"):
        cloud.run("verify", raw, oracle, url)
    assert len(list(store.list())) == 1
    result = cloud.run("stage", raw, oracle, url)
    assert result["verified_files"] == 2 and result["reused"] == 1
    assert list(store.list())[0] == original
    monkeypatch.setattr(cloud, "put_if_absent", lambda *_: pytest.fail("unexpected upload"))
    assert cloud.run("verify", raw, oracle, url)["reused"] == 2
    assert cloud.run("stage", raw, oracle, url)["reused"] == 2


def test_source_must_match_oracle_before_opening_store(corpus, monkeypatch):
    raw, oracle, _ = corpus
    monkeypatch.setattr(cloud, "open_store", lambda _: pytest.fail("unexpected connection"))
    (raw / "copy-00/events.json.gz").write_bytes((raw / "copy-01/events.json.gz").read_bytes())
    with pytest.raises(cloud.Failure, match="SHA-256"):
        cloud.run("stage", raw, oracle, URL)
    (raw / "copy-00/link").symlink_to(raw)
    with pytest.raises(cloud.Failure, match="Unexpected"):
        cloud.run("stage", raw, oracle, URL)


def test_extra_objects_and_same_size_corruption_block_writes(corpus):
    raw, oracle, store = corpus
    store.put("other-file", b"unrelated")
    with pytest.raises(cloud.Failure, match="Unexpected"):
        cloud.run("stage", raw, oracle, URL)
    store.delete("other-file")
    key = "copy-00/events.json.gz"
    store.put(key, b"x" * (raw / key).stat().st_size)
    original = list(store.list())
    with pytest.raises(cloud.Failure, match="SHA-256"):
        cloud.run("stage", raw, oracle, URL)
    assert list(store.list()) == original


def test_retry_after_lost_upload_ack_preserves_the_winner(corpus, monkeypatch):
    raw, oracle, store = corpus
    create = store.put_if_absent
    outcomes = []

    def write(key, data):
        outcomes.append(create(key, data))
        if len(outcomes) == 1:
            raise TimeoutError("secret")
        return outcomes[-1]

    monkeypatch.setattr(store, "put_if_absent", write)
    assert cloud.run("stage", raw, oracle, URL)["verified_files"] == 2
    assert outcomes == [True, False, True]


def test_condition_unavailable_or_lost_race_never_overwrites(corpus, monkeypatch):
    raw, oracle, store = corpus
    monkeypatch.setattr(store, "put_if_absent", lambda *_: None)
    with pytest.raises(cloud.Failure, match="Conditional"):
        cloud.run("stage", raw, oracle, URL)
    assert not list(store.list())

    def race(key, data):
        store.put(key, b"x" * len(data))
        return False

    monkeypatch.setattr(store, "put_if_absent", race)
    with pytest.raises(cloud.Failure, match="differs"):
        cloud.run("stage", raw, oracle, URL)
    with pytest.raises(cloud.Failure, match="SHA-256"):
        cloud.run("verify", raw, oracle, URL)


@pytest.mark.parametrize("url", ["file:///root/run/raw/", "gs://testing/raw/", "s3://testing/",
                                "az://testing/../raw/", "gs://testing/abc%2f/raw/",
                                "az://testing/run/raw/?sig=secret", "s3://id:secret@bucket/run/raw"])
def test_reject_unsafe_prefix_without_logging_options(corpus, capsys, url):
    raw, oracle, _ = corpus
    assert cloud.main(["stage", "--raw", str(raw), "--oracle", str(oracle), "--url", url]) == 1
    assert "secret" not in capsys.readouterr().err


def test_secret_in_provider_error_is_redacted(corpus, monkeypatch, capsys):
    raw, oracle, store = corpus

    def failed():
        raise RuntimeError("secret")

    monkeypatch.setattr(store, "list", failed)
    assert cloud.main(["verify", "--raw", str(raw), "--oracle", str(oracle), "--url", URL]) == 1
    assert "secret" not in capsys.readouterr().err


def test_verify_hashes_in_bounded_blocks():
    class Stream(io.BytesIO):
        def read(self, size):
            assert 0 < size <= 1 << 20
            return super().read(size)

    body = b"x" * (2 << 20) + b"tail"
    assert cloud.digest(Stream(body)) == (len(body), hashlib.sha256(body).hexdigest())
