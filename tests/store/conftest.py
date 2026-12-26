"""Fixtures shared by the store tests. Every store lives in a pytest temp directory."""

import pytest
from store_testlib import SECRET_KEY, Clock

from trailgrep.store import SecretPolicy, Store


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "trailgrep.db")


@pytest.fixture
def secret_dir(tmp_path):
    folder = tmp_path / "mounted"
    folder.mkdir()
    return folder


@pytest.fixture
def env(secret_dir):
    return {"TRAILGREP_SECRET_KEY": SECRET_KEY, "TRAILGREP_SECRET_SLACK": "https://hooks.example.com/T1/B1/xyz",
            "HOME_TOKEN": "must-not-be-readable"}


@pytest.fixture
def store(db_path, clock, env, secret_dir):
    policy = SecretPolicy(file_dirs=[str(secret_dir)])
    opened = Store(db_path, env=env, clock=clock, secret_policy=policy)
    yield opened
    opened.close()
