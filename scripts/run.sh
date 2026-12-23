#!/bin/sh
# Harbor gate for #17262: structure -> empty fails -> reference passes -> mutation -> ruff -> mypy
# Writes the (path-sanitized) transcript to docs/test-results.txt and exits non-zero on any failure.
set -eu
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
WORK=$(mktemp -d)
OUT=$(mktemp)
TASK_ROOT=$(pwd)
cleanup() {
  rc=$?
  trap - EXIT
  sed -e "s#$WORK#<workdir>#g" -e "s#$TASK_ROOT#<task>#g" "$OUT" > docs/test-results.txt
  if [ "$rc" -eq 0 ]; then
    if ! "$PY" scripts/validate_structure.py >> docs/test-results.txt 2>&1; then
      rc=1
    fi
  fi
  rm -rf "$WORK" "$OUT"
  exit "$rc"
}
trap cleanup EXIT
exec > "$OUT" 2>&1

echo "== [1/7] structure check =="
"$PY" scripts/validate_structure.py

echo "== [2/7] empty submission must fail =="
cp -r starter "$WORK/empty"
set +e
HARBOR_WORKDIR="$WORK/empty" "$PY" -m pytest tests/test_outputs.py --tb=no -p no:cacheprovider > "$WORK/empty.log" 2>&1
EMPTY_RC=$?
set -e
if [ "$EMPTY_RC" -eq 0 ]; then
  echo "FAIL: empty submission passed grading"
  cat "$WORK/empty.log"
  exit 1
fi
echo "empty submission failed as expected (exit=$EMPTY_RC): $(tail -1 "$WORK/empty.log")"

echo "== [3/7] apply reference solution =="
cp -r starter "$WORK/ref"
sh solution/solve.sh "$WORK/ref"

echo "== [4/7] mutation testing =="
HARBOR_WORKDIR="$WORK/ref" "$PY" scripts/mutation_check.py "$WORK/ref"

echo "== [5/7] reference pytest -v =="
HARBOR_GATE_RUN=1 HARBOR_WORKDIR="$WORK/ref" "$PY" -m pytest tests/test_outputs.py -v -p no:cacheprovider

echo "== [6/7] ruff =="
"$PY" -m ruff check --force-exclude .

echo "== [7/7] mypy =="
"$PY" -m mypy solution/app

echo "ALL GATES PASSED"
