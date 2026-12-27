#!/bin/sh
# Build the native chunk reader and writer, the library `trailgrep.engine.chunk.native`
# loads:
#
#   native/target/release/libtrailgrep_core.dylib    (macOS)
#   native/target/release/libtrailgrep_core.so       (Linux)
#
# Usage:
#   native/build.sh              build the release library
#   native/build.sh --test       run the unit tests of the crate, then build
#   native/build.sh --install    build, then copy the library to src/trailgrep/_native/
#                                (where an installed package looks for it first)
#   native/build.sh --offline    anything else is handed to cargo
#
# It uses the Rust toolchain of the project (.tooling/rust) when there is one, else
# `cargo` from PATH. The crates named in Cargo.lock are fetched from crates.io the
# first time; after that the build needs no network (`--offline`).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")

if [ -x "$root/.tooling/rust/cargo/bin/cargo" ]; then
    RUSTUP_HOME="$root/.tooling/rust/rustup"
    CARGO_HOME="$root/.tooling/rust/cargo"
    PATH="$CARGO_HOME/bin:$PATH"
    export RUSTUP_HOME CARGO_HOME PATH
fi
if ! command -v cargo >/dev/null 2>&1; then
    echo "native/build.sh: cargo was not found: install Rust (https://rustup.rs) first" >&2
    exit 1
fi

run_tests=no
install=no
for argument in "$@"; do
    shift
    case "$argument" in
        --test) run_tests=yes ;;
        --install) install=yes ;;
        *) set -- "$@" "$argument" ;;
    esac
done

# The folders of this machine stay out of the library: without this the messages of
# the crates it is built from carry the path of the folder they were unpacked in.
cargo_home=${CARGO_HOME:-$HOME/.cargo}
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$cargo_home=cargo --remap-path-prefix=$here=native"
export RUSTFLAGS

cd "$here"
if [ "$run_tests" = yes ]; then
    cargo test --locked "$@"
fi
cargo build --release --locked "$@"

for name in libtrailgrep_core.dylib libtrailgrep_core.so; do
    if [ -f "target/release/$name" ]; then
        echo "built native/target/release/$name"
        if [ "$install" = yes ]; then
            mkdir -p "$root/src/trailgrep/_native"
            cp "target/release/$name" "$root/src/trailgrep/_native/$name"
            echo "copied to src/trailgrep/_native/$name"
        fi
    fi
done
