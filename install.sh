#!/usr/bin/env bash
# Installs MaaSSpec into ./.venv and builds the web UI. Changes nothing outside this folder.
#
# Finds Python 3.12+, creates .venv, installs the package (pydantic is the only runtime dependency),
# builds the web UI when Node 20+ is present, and runs a self-check. It does not change PATH, does not
# need root, and is safe to run again.
#
#   ./install.sh [--no-ui] [--dev] [--python PATH]
#
#   --no-ui        skip the web UI build (the command line tool works without it)
#   --dev          also install pytest and ruff, and run the tests
#   --python PATH  Python 3.12+ to use; defaults to $MAASSPEC_PYTHON, then the first suitable one found
set -euo pipefail
cd "$(dirname "$0")"

no_ui=0
dev=0
python="${MAASSPEC_PYTHON:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --no-ui) no_ui=1 ;;
    --dev) dev=1 ;;
    --python)
      [ $# -ge 2 ] || { echo "error: --python needs a path" >&2; exit 2; }
      python="$2"
      shift
      ;;
    -h | --help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "error: unknown option $1 (try --help)" >&2
      exit 2
      ;;
  esac
  shift
done

fail() {
  echo "error: $1" >&2
  exit 1
}

step() {
  echo "==> $1"
}

suitable() {
  "$@" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' >/dev/null 2>&1
}

found=""
if [ -n "$python" ]; then
  suitable "$python" && found="$python"
else
  for candidate in python3.14 python3.13 python3.12 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 && suitable "$candidate"; then
      found="$candidate"
      break
    fi
  done
fi
[ -n "$found" ] || fail "Python 3.12 or newer was not found. Install it from https://www.python.org/downloads/ (or pass --python PATH) and run this again."

if [ -x .venv/bin/python ]; then
  venv_python=".venv/bin/python"
elif [ -x .venv/Scripts/python.exe ]; then
  venv_python=".venv/Scripts/python.exe"
else
  venv_python=""
fi
# A .venv without pip is what a failed first run leaves behind (Debian and Ubuntu without python3-venv): make it again.
if [ -z "$venv_python" ] || ! suitable "$venv_python" || ! "$venv_python" -m pip --version >/dev/null 2>&1; then
  step "Creating .venv"
  "$found" -m venv --clear .venv || fail "Could not create the virtual environment."
  if [ -x .venv/bin/python ]; then venv_python=".venv/bin/python"; else venv_python=".venv/Scripts/python.exe"; fi
fi

target="."
[ "$dev" -eq 1 ] && target=".[dev]"
step "Installing MaaSSpec (pydantic is the only runtime dependency)"
"$venv_python" -m pip install --disable-pip-version-check --quiet -e "$target" \
  || fail "pip could not install the package. Run it without --quiet to see why: $venv_python -m pip install -e ."

ui_built=0
if [ "$no_ui" -eq 1 ]; then
  echo "Skipping the web UI (--no-ui)."
else
  major=0
  if command -v node >/dev/null 2>&1; then
    major="$(node -p "process.versions.node.split('.')[0]")"
  fi
  if [ "$major" -lt 20 ]; then
    echo "Node 20 or newer was not found, so the web UI was not built. Install Node from https://nodejs.org/ and run this again, or use --no-ui." >&2
  else
    step "Building the web UI (npm ci --ignore-scripts, then build)"
    npm --prefix ui/app ci --ignore-scripts --no-audit --no-fund || fail "npm ci failed."
    npm --prefix ui/app run build || fail "The web UI build failed."
    ui_built=1
  fi
fi

step "Self-check"
"$venv_python" -m maasspec validate examples/fixture.spectrum.json || fail "The self-check failed: the example spectrum did not validate."
if [ "$dev" -eq 1 ]; then
  step "Running the tests"
  "$venv_python" -m pytest -q || fail "Some tests failed."
fi

echo
echo "MaaSSpec is installed."
echo "  Analyze a file:  ./maasspec.sh analyze <file> --out spectrum.json"
echo "  Public feeds:    ./maasspec.sh feed list"
if [ "$ui_built" -eq 1 ]; then
  echo "  Web UI:          ./maasspec.sh serve     (prints http://127.0.0.1:8787/#t=<token>)"
else
  echo "  Web UI:          not built (see above)"
fi
echo "Keys come from the environment only: MAASSPEC_ABUSECH_KEY, MAASSPEC_NOCTORNAL_URL, MAASSPEC_INGEST_KEY."
