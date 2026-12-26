"""The words the cluster harness starts a node in a container with."""

import os

import pytest

from bench.harness import cluster, containers


HOME = "/work/run/node-0"
ENV = {
    "PATH": "/usr/bin", "HOME": "/home/someone", "PYTHONPATH": "/checkout/src",
    "TRAILGREP_ENGINE": "chunk", "TRAILGREP_ENGINE_URL": "s3://cluster/index",
    "TRAILGREP_S3_ENDPOINT": "http://127.0.0.1:9444",
    "TRAILGREP_CHUNK_CACHE_DIR": HOME + "/cache",
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_REGION": "us-east-1",
    "AWS_SHARED_CREDENTIALS_FILE": os.devnull, "AWS_CONFIG_FILE": os.devnull,
}


def pairs(words, flag):
    return [words[at + 1] for at, word in enumerate(words[:-1]) if word == flag]


def test_only_the_settings_of_the_node_go_into_the_container():
    env = containers.node_environment(ENV)
    assert set(env) == {name for name in ENV if name.startswith(("TRAILGREP_", "AWS_"))}
    assert "PATH" not in env and "HOME" not in env and "PYTHONPATH" not in env


def test_the_loopback_of_the_computer_becomes_the_name_a_container_reaches_it_under():
    env = containers.node_environment(ENV)
    assert env["TRAILGREP_S3_ENDPOINT"] == "http://host.docker.internal:9444"
    assert env["TRAILGREP_ENGINE_URL"] == "s3://cluster/index"
    assert containers.node_environment({"TRAILGREP_S3_ENDPOINT": "http://localhost:9444/"}) \
        == {"TRAILGREP_S3_ENDPOINT": "http://host.docker.internal:9444/"}
    # An address that only looks like it is left alone.
    assert containers.node_environment({"TRAILGREP_X": "http://127.0.0.10:1"}) \
        == {"TRAILGREP_X": "http://127.0.0.10:1"}


def test_a_file_of_the_computer_is_not_named_in_the_container():
    env = containers.node_environment(ENV)
    assert env["AWS_SHARED_CREDENTIALS_FILE"] == "/dev/null"
    assert env["AWS_CONFIG_FILE"] == "/dev/null"


def test_the_folder_of_the_node_is_the_volume_of_the_image():
    assert containers.inside(HOME + "/data", HOME) == "/var/lib/trailgrep/data"
    assert containers.inside(HOME, HOME) == "/var/lib/trailgrep"
    assert containers.inside(HOME + "-other/data", HOME) == HOME + "-other/data"
    assert containers.inside("s3://cluster/raw", HOME) == "s3://cluster/raw"


def test_an_ingest_node_is_run_with_the_words_a_machine_would_be_given():
    words = ["node", "ingest", "s3://cluster/raw", "--index", "flaws", "--workers", "2",
             "--data-dir", HOME + "/data", "--json"]
    run = containers.run_words("trailgrep:local", "node-a", words, ENV, HOME, cpus=2.0,
                               memory="4g")
    assert run[:5] == ["docker", "run", "--rm", "--name", "node-a"]
    assert pairs(run, "--cpus") == ["2"] and pairs(run, "--memory") == ["4g"]
    assert pairs(run, "--publish") == []
    at = run.index("trailgrep:local")
    assert run[at + 1:] == ["node", "ingest", "s3://cluster/raw", "--index", "flaws",
                            "--workers", "2", "--data-dir", "/var/lib/trailgrep/data", "--json"]
    given = dict(item.split("=", 1) for item in pairs(run[:at], "--env"))
    assert given["TRAILGREP_CHUNK_CACHE_DIR"] == "/var/lib/trailgrep/cache"
    assert given["TRAILGREP_S3_ENDPOINT"] == "http://host.docker.internal:9444"
    assert "PYTHONPATH" not in given


def test_a_search_node_listens_on_every_interface_and_is_published_on_the_loopback():
    words = ["node", "search", "--listen", "127.0.0.1:18291", "--workers", "4",
             "--data-dir", HOME + "/data"]
    run = containers.run_words("trailgrep:local", "node-b", words, ENV, HOME)
    assert pairs(run, "--publish") == ["127.0.0.1:18291:18291"]
    assert pairs(run, "--cpus") == [] and pairs(run, "--memory") == []
    at = run.index("trailgrep:local")
    assert run[at + 1:at + 5] == ["node", "search", "--listen", "0.0.0.0:18291"]


def test_a_folder_of_the_computer_is_refused(tmp_path):
    logs = str(tmp_path)
    with pytest.raises(ValueError) as caught:
        containers.run_words("trailgrep:local", "node-c", ["node", "ingest", logs], ENV, HOME)
    assert "bucket" in str(caught.value)


class Args(object):
    docker = "trailgrep:local"
    cpus = 2.0
    memory = None


def test_the_harness_says_how_its_nodes_were_run():
    assert cluster._machines(Args()) == {
        "nodes_run_as": "containers", "image": "trailgrep:local", "cpus_per_node": 2.0,
        "memory_per_node": None}
    plain = Args()
    plain.docker = None
    assert cluster._machines(plain) == {"nodes_run_as": "processes"}


def test_the_words_after_the_command_are_what_the_image_is_given():
    words = cluster.trailgrep("node", "status")
    assert words[len(cluster.trailgrep()):] == ["node", "status"]
