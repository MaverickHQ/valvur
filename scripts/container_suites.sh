#!/usr/bin/env bash
# The container suites, started one way (04, Requirement 6; D83l).
#
#   scripts/container_suites.sh <python> [--timing]
#
# <python> is the interpreter that has valvur and pytest: the project's own for CI,
# the one the built wheel was installed into for the release. VALVUR_IMAGE, in the
# environment, names the image the suites run against.
#
# Three runs at most, and no test in two of them:
#   1. the constraint files and test_not_cuttable.py, whole;
#   2. every other test marked e2e;
#   3. with --timing, the tests marked timing.
#
# Each is `<python> -m pytest -q -rP`. `-rP` shows what a passing test printed: the
# memory measurement is one number a passing run must still leave in the log. The
# interpreter is called by its path and its folder is never put on the PATH, so a
# test that starts `valvur` by name finds what the machine has, not what this
# interpreter happens to sit beside.
#
# CI passes --timing. The release does not run the timing tests (decision 5, the owner,
# 2026-12-24): a timing on a shared runner fails for the runner's reasons, and a
# release should not.
#
# The first run that fails ends the script, named, with pytest's own status.
set -uo pipefail

usage() {
  echo "usage: scripts/container_suites.sh <python> [--timing]" >&2
  exit 2
}

[ $# -ge 1 ] && [ $# -le 2 ] || usage
python="$1"
timing=""
if [ $# -eq 2 ]; then
  [ "$2" = "--timing" ] || usage
  timing=yes
fi
[ -x "$python" ] || usage
case "$python" in
  /*) ;;
  *) python="$(pwd)/$python" ;;
esac

cd "$(dirname "$0")/.."

suite() {
  local what="$1"
  shift
  "$python" -m pytest -q -rP "$@"
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "container suites: $what failed (pytest ended $status)" >&2
    exit "$status"
  fi
}

suite "the constraint tests" tests/test_constraints_*.py tests/test_not_cuttable.py
suite "the tests marked e2e" -m e2e \
  "--ignore-glob=tests/test_constraints_*.py" --ignore=tests/test_not_cuttable.py
if [ -n "$timing" ]; then
  suite "the tests marked timing" -m timing
fi
