#!/bin/sh
# Apply the reference solution into a submission workdir: solve.sh <workdir>
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
WORK="${1:?usage: solve.sh <workdir>}"
mkdir -p "$WORK/app"
cp "$HERE/app/supply_security.py" "$WORK/app/supply_security.py"
cp "$HERE/app/__init__.py" "$WORK/app/__init__.py"
echo "reference solution applied to $WORK"
