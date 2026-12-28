# syntax=docker/dockerfile:1
#
# Trailgrep image: the server (API, web app, ingest workers and detection scheduler in
# one process, `trailgrep serve`) and, with another command, a search node or an ingest
# node. With no engine named it uses the built-in engine and keeps the index in the
# data volume; docker-compose.yml names Quickwit, which runs in its own container.
#
# Build from the repository root, because the build needs pyproject.toml, src/, web/ and
# native/:
#
#   docker build -f deploy/docker/Dockerfile -t trailgrep:local .
#
# Status on 26 December 2026: built on one Apple-silicon laptop (linux/arm64, Python
# 3.12.16, Docker 28.4) and run as the server, the search nodes and the ingest nodes of
# docker-compose.cluster.yml, and alone, where it served the web app and /healthz. The
# nodes were timed in containers with the native reader and with the Python one
# (bench/results/chunk-engine-containers.json). Not built for linux/amd64. The test suite
# has only run on Python 3.9.6 on macOS; in the image only those commands were run.

ARG PYTHON_VERSION=3.12
ARG RUST_VERSION=1

# --------------------------------------------------------------- native stage
# The chunk reader of the built-in engine, written in Rust (native/README.md). The engine
# reads chunks with it when the library is in the _native folder of the package, and with
# its Python reader when it is not: both give the same answers. The crates named in
# native/Cargo.lock are fetched from crates.io here.
FROM rust:${RUST_VERSION}-slim-bookworm AS native
WORKDIR /opt/trailgrep/native
COPY native/Cargo.toml native/Cargo.lock ./
COPY native/trailgrep-core ./trailgrep-core
RUN cargo build --release --locked

# ---------------------------------------------------------------- build stage
FROM python:${PYTHON_VERSION}-slim-bookworm AS build

# Optional dependency groups from pyproject.toml, comma separated, for example
# `--build-arg EXTRAS=zstd,parquet`. The default installs none: the S3 object store uses
# Trailgrep's own client and needs no extra package.
ARG EXTRAS=""

# The image keeps the layout of a source checkout, with web/, rules/ and skills/ next to
# src/, because that is where the server looks for the web app, the rule packs and the
# agent skills by default, and because the package build names all three (the
# force-include table of pyproject.toml) and fails without them. The install is editable
# so the package runs from src/ and is not copied away from web/. An editable install
# records this path, so it is the same in both stages.
WORKDIR /opt/trailgrep/app
COPY pyproject.toml README.md ./
COPY src ./src
COPY web ./web
COPY rules ./rules
COPY skills ./skills

RUN python -m venv /opt/trailgrep \
 && /opt/trailgrep/bin/pip install --no-cache-dir --upgrade pip \
 && if [ -n "${EXTRAS}" ]; then \
        /opt/trailgrep/bin/pip install --no-cache-dir --editable ".[${EXTRAS}]"; \
    else \
        /opt/trailgrep/bin/pip install --no-cache-dir --editable .; \
    fi \
 && /opt/trailgrep/bin/python -m compileall -q src

# -------------------------------------------------------------- runtime stage
FROM python:${PYTHON_VERSION}-slim-bookworm

LABEL org.opencontainers.image.title="Trailgrep" \
      org.opencontainers.image.description="Security log search and detection on object storage" \
      org.opencontainers.image.licenses="Apache-2.0"

# A fixed numeric id lets Kubernetes enforce runAsNonRoot and makes volume ownership
# predictable across hosts. /srv/trailgrep-index is where docker-compose.cluster.yml
# mounts the index volume its containers share; a new volume takes the owner it has here.
RUN groupadd --system --gid 10001 trailgrep \
 && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/trailgrep \
        --shell /usr/sbin/nologin trailgrep \
 && mkdir -p /var/lib/trailgrep /srv/trailgrep-index \
 && chown 10001:10001 /var/lib/trailgrep /srv/trailgrep-index

# The virtual environment and, inside it, app/ with src/ and web/, then the native chunk
# reader where the package looks for it first.
COPY --from=build /opt/trailgrep /opt/trailgrep
COPY --from=native /opt/trailgrep/native/target/release/libtrailgrep_core.so \
     /opt/trailgrep/app/src/trailgrep/_native/libtrailgrep_core.so
COPY deploy/docker/healthcheck.py /opt/trailgrep/healthcheck.py

# MALLOC_ARENA_MAX: the C library gives every thread a heap of its own, up to eight for
# each processor, and keeps with a heap what its thread has freed. A server reads the
# answers of its search nodes on many threads, and with a heap for each it held about
# twice the memory under eight searches at once
# (bench/results/failure-drills-24gb.md). With this, four heaps are shared by all the
# threads of a process. Set another number with -e, or 0 for the C library's own choice.
ENV PATH="/opt/trailgrep/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MALLOC_ARENA_MAX=4 \
    TRAILGREP_DATA_DIR=/var/lib/trailgrep \
    TRAILGREP_LISTEN=0.0.0.0:8280

USER 10001:10001
WORKDIR /var/lib/trailgrep
VOLUME ["/var/lib/trailgrep"]
EXPOSE 8280

# GET /healthz is the unauthenticated liveness endpoint (docs/spec/api.md).
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=5 \
    CMD ["python", "/opt/trailgrep/healthcheck.py"]

ENTRYPOINT ["trailgrep"]
CMD ["serve"]
