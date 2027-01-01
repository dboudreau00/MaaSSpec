#!/bin/sh
# Runs MaaSSpec from the .venv that install.sh made: ./maasspec.sh serve
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -x "$here/.venv/bin/python" ]; then
  exec "$here/.venv/bin/python" -m maasspec "$@"
elif [ -x "$here/.venv/Scripts/python.exe" ]; then
  exec "$here/.venv/Scripts/python.exe" -m maasspec "$@"
fi
echo "MaaSSpec is not installed here. Run ./install.sh first." >&2
exit 1
