#!/usr/bin/env bash
#
# Trailgrep local quick start for macOS and Linux, without Docker.
#
# What it does, in order:
#   1. checks that Python 3.9 or later is available;
#   2. downloads the Quickwit 0.9.3 release archive for this platform;
#   3. verifies the archive's SHA-256 against the pinned digest file, and only then
#      unpacks it and runs the binary once (`quickwit --version`);
#   4. creates the Trailgrep data directory and a small launcher for the engine;
#   5. prints the next commands.
#
# It is safe to run again: a verified install is detected and left alone. It writes only
# inside the install directory and the data directory, and it never asks for elevated
# privileges.
#
# Works with the bash 3.2 that macOS ships.
#
# Status on 24 December 2026: syntax-checked and exercised offline with a stand-in
# archive (tests/deploy), and run once with --archive on the real release archive for
# macOS on Apple silicon: the pinned digest matched, the engine unpacked and reported its
# version. The download step itself and the other three platforms have not been run.

set -euo pipefail

QUICKWIT_VERSION="0.9.3"
RELEASE_BASE="https://github.com/quickwit-oss/quickwit/releases/download"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

install_dir="${HOME}/.local/share/trailgrep"
data_dir="${TRAILGREP_DATA_DIR:-./trailgrep-data}"
checksums="${SCRIPT_DIR}/quickwit-${QUICKWIT_VERSION}.sha256"
archive=""
dry_run=0
tmp=""

usage() {
  cat <<EOF
Usage: install.sh [options]

Options:
  --install-dir DIR   Where the Quickwit release is unpacked.
                      Default: ${HOME}/.local/share/trailgrep
  --data-dir DIR      Trailgrep data directory. Default: \$TRAILGREP_DATA_DIR, or ./trailgrep-data
  --archive FILE      Use a release archive you already downloaded (offline install).
                      It is verified exactly like a downloaded one.
  --checksums FILE    Digest file in sha256sum format.
                      Default: quickwit-${QUICKWIT_VERSION}.sha256 next to this script
  --dry-run           Print what would be done, change nothing, download nothing.
  -h, --help          Show this help.
EOF
}

say() { printf '%s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

cleanup() {
  if [ -n "${tmp}" ] && [ -d "${tmp}" ]; then
    rm -rf "${tmp}"
  fi
}
trap cleanup EXIT

while [ "$#" -gt 0 ]; do
  case "$1" in
    --install-dir) [ "$#" -ge 2 ] || fail "--install-dir needs a value"; install_dir="$2"; shift 2 ;;
    --data-dir)    [ "$#" -ge 2 ] || fail "--data-dir needs a value"; data_dir="$2"; shift 2 ;;
    --archive)     [ "$#" -ge 2 ] || fail "--archive needs a value"; archive="$2"; shift 2 ;;
    --checksums)   [ "$#" -ge 2 ] || fail "--checksums needs a value"; checksums="$2"; shift 2 ;;
    --dry-run)     dry_run=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             usage >&2; fail "unknown option: $1" ;;
  esac
done

[ -n "${install_dir}" ] || fail "--install-dir must not be empty"
[ -n "${data_dir}" ] || fail "--data-dir must not be empty"

# ------------------------------------------------------------------ 1. Python

find_python() {
  local candidate
  for candidate in "${PYTHON:-}" python3 python; do
    [ -n "${candidate}" ] || continue
    if command -v "${candidate}" >/dev/null 2>&1 &&
       "${candidate}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' \
         >/dev/null 2>&1; then
      command -v "${candidate}"
      return 0
    fi
  done
  return 1
}

python="$(find_python)" || fail "Python 3.9 or later was not found.
  macOS:  install the Xcode command line tools (xcode-select --install) or python.org's installer
  Linux:  install the python3 package of your distribution
  Then run this script again, or set PYTHON to the interpreter to use."
python_version="$("${python}" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"

# ---------------------------------------------------------------- 2. Platform

case "$(uname -s)" in
  Darwin) os="apple-darwin" ;;
  Linux)  os="unknown-linux-gnu" ;;
  *)      fail "unsupported system $(uname -s): this script covers macOS and Linux. On Windows, use WSL 2 or Docker (deploy/docker)." ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch="aarch64" ;;
  x86_64|amd64)  arch="x86_64" ;;
  *)             fail "unsupported CPU $(uname -m): Quickwit publishes aarch64 and x86_64 builds" ;;
esac

release="quickwit-v${QUICKWIT_VERSION}"
asset="${release}-${arch}-${os}.tar.gz"
url="${RELEASE_BASE}/v${QUICKWIT_VERSION}/${asset}"
target="${install_dir}/${release}"
binary="${target}/quickwit"
marker="${target}/.trailgrep-verified"
launcher="${install_dir}/bin/trailgrep-engine"

# --------------------------------------------------------- 3. Expected digest

[ -f "${checksums}" ] || fail "digest file not found: ${checksums}
  Run install.sh from a checkout of the repository, or pass --checksums FILE."
expected="$(awk -v name="${asset}" '!/^#/ && $2 == name { print $1 }' "${checksums}")"
case "${expected}" in
  *[!0-9a-f]*|"") fail "no SHA-256 digest for ${asset} in ${checksums}" ;;
esac
[ "${#expected}" -eq 64 ] || fail "the digest for ${asset} in ${checksums} is not 64 hex characters"

sha256_of() {
  "${python}" - "$1" <<'PY'
import hashlib
import sys

digest = hashlib.sha256()
with open(sys.argv[1], "rb") as handle:
    for chunk in iter(lambda: handle.read(1 << 20), b""):
        digest.update(chunk)
print(digest.hexdigest())
PY
}

download() {
  # $1 = URL, $2 = destination file. HTTPS only, including redirects.
  if command -v curl >/dev/null 2>&1; then
    curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 \
      --retry 3 --silent --show-error --output "$2" "$1"
  else
    "${python}" - "$1" "$2" <<'PY'
import shutil
import sys
import urllib.request

url, destination = sys.argv[1], sys.argv[2]
if not url.startswith("https://"):
    sys.exit("refusing a download that is not HTTPS: %s" % url)
with urllib.request.urlopen(url, timeout=60) as response, open(destination, "wb") as out:
    shutil.copyfileobj(response, out)
PY
  fi
}

installed=0
if [ -x "${binary}" ] && [ -f "${marker}" ] && [ "$(cat "${marker}")" = "${expected}" ]; then
  installed=1
fi

if [ "${dry_run}" -eq 1 ]; then
  say "Dry run: nothing is downloaded or written."
  say "  python:       ${python} (${python_version})"
  say "  platform:     ${arch}-${os}"
  say "  archive:      ${archive:-${url}}"
  say "  sha256:       ${expected}"
  say "  install dir:  ${install_dir}"
  say "  data dir:     ${data_dir}"
  if [ "${installed}" -eq 1 ]; then
    say "  quickwit:     already installed and verified, would be left alone"
  else
    say "  quickwit:     would be downloaded, verified and unpacked to ${target}"
  fi
  exit 0
fi

if [ "$(id -u)" -eq 0 ]; then
  warn "running as root is not needed; a normal user account is enough"
fi

say "Python ${python_version} found at ${python}"

# ------------------------------------------------- 4. Download, verify, unpack

if [ "${installed}" -eq 1 ]; then
  say "Quickwit ${QUICKWIT_VERSION} is already installed and verified at ${target}"
else
  mkdir -p "${install_dir}"
  tmp="$(mktemp -d "${install_dir}/.install.XXXXXX")"
  if [ -n "${archive}" ]; then
    [ -f "${archive}" ] || fail "archive not found: ${archive}"
    source_file="${archive}"
    say "Using the local archive ${archive}"
  else
    source_file="${tmp}/${asset}"
    say "Downloading ${url}"
    download "${url}" "${source_file}" || fail "download failed: ${url}"
  fi

  actual="$(sha256_of "${source_file}")"
  if [ "${actual}" != "${expected}" ]; then
    fail "checksum mismatch for ${asset}
  expected ${expected}
  actual   ${actual}
  The archive was not unpacked and nothing from it was run. Download it again; if the
  mismatch repeats, do not use the file."
  fi
  say "SHA-256 verified: ${actual}"

  mkdir "${tmp}/unpack"
  tar -xzf "${source_file}" -C "${tmp}/unpack"
  [ -f "${tmp}/unpack/${release}/quickwit" ] ||
    fail "the archive does not contain ${release}/quickwit"
  chmod +x "${tmp}/unpack/${release}/quickwit"

  # Swap the new release in. A previous copy of the same release is replaced.
  rm -rf "${target}.old"
  if [ -e "${target}" ]; then
    mv "${target}" "${target}.old"
  fi
  mv "${tmp}/unpack/${release}" "${target}"
  printf '%s\n' "${expected}" > "${marker}"
  rm -rf "${target}.old"
  say "Quickwit ${QUICKWIT_VERSION} unpacked to ${target}"
fi

# The binary runs for the first time here, after its archive matched the digest.
if version_line="$("${binary}" --version 2>&1)"; then
  say "Engine reports: ${version_line}"
else
  fail "${binary} did not run:
${version_line}
  On Linux, Quickwit needs glibc and the OpenSSL runtime library (libssl)."
fi

# ------------------------------------------------- 5. Data directory, launcher

if [ ! -d "${data_dir}" ]; then
  mkdir -p "${data_dir}"
  # The data directory holds the metadata database and encrypted sink secrets.
  chmod 700 "${data_dir}"
  say "Created the data directory ${data_dir}"
else
  say "Data directory ${data_dir} already exists, left as it is"
fi
mkdir -p "${data_dir}/engine"
data_dir_abs="$(cd "${data_dir}" && pwd)"

mkdir -p "${install_dir}/bin"
{
  printf '#!/usr/bin/env bash\n'
  printf '# Starts the Quickwit engine for a local Trailgrep install. Written by install.sh;\n'
  printf '# run install.sh again to regenerate it. Quickwit listens on 127.0.0.1:7280.\n'
  printf 'export QW_CONFIG=%q\n' "${target}/config/quickwit.yaml"
  printf 'export QW_DATA_DIR=%q\n' "${data_dir_abs}/engine"
  printf 'exec %q run "$@"\n' "${binary}"
} > "${launcher}.new"
chmod +x "${launcher}.new"
mv "${launcher}.new" "${launcher}"

# ------------------------------------------------------------- 6. Next steps

cat <<EOF

Done. Next steps:

  1. Start the search engine and leave it running (use a second terminal):

       ${launcher}

  2. Install Trailgrep into a virtual environment. The -e option runs it from this
     checkout, which is where the server finds the web app (the web/ folder):

       cd ${REPO_ROOT}
       ${python} -m venv .venv
       . .venv/bin/activate
       pip install -e .

  3. Point Trailgrep at the data directory and at this engine, and check the setup.
     Without TRAILGREP_ENGINE, Trailgrep uses its own built-in engine, which needs
     no engine process at all:

       export TRAILGREP_DATA_DIR=${data_dir_abs}
       export TRAILGREP_ENGINE=quickwit
       trailgrep doctor

  4. Load sample logs and the starter rules:

       trailgrep demo

  5. Start the server, then open http://127.0.0.1:8280 in a browser:

       trailgrep serve

Docs: docs/site/getting-started/local-quick-start.md
EOF
