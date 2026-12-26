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
# VALVUR_SUITE_PART, in the environment, names one part to run in place of them all, so
# that CI gives each its own runner and waits for the slowest, not the sum:
#   constraints   run 1;
#   e2e-<k>of<n>  the k-th of n shares of run 2, shared out by test file;
#   timing        run 3, which needs --timing.
# Every test the whole script runs is in exactly one part, for any n. Unset, the script
# runs every suite, as the release and the lane call it. A name that is no part is
# refused before anything runs.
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

part="${VALVUR_SUITE_PART:-}"
share="" shares=""
no_such_part() {
  echo "container suites: no part named '$part': constraints, e2e-<k>of<n>, timing" >&2
  exit 2
}
case "$part" in
  "" | constraints) ;;
  timing)
    if [ -z "$timing" ]; then
      echo "container suites: the part 'timing' needs --timing" >&2
      exit 2
    fi
    ;;
  e2e-[1-9]of[1-9])
    share="${part#e2e-}" && share="${share%of*}"
    shares="${part#*of}"
    [ "$share" -le "$shares" ] || no_such_part
    ;;
  *) no_such_part ;;
esac

# The test files of one share of run 2: down the tests folder in byte order, the
# constraint files left out, every <shares>-th file from the <share>-th. A file is in
# one share and no other, whatever the folder holds.
shared_out() {
  local count=0 file
  printf '%s\n' tests/test_*.py | LC_ALL=C sort | while IFS= read -r file; do
    case "$file" in
      tests/test_constraints_*.py | tests/test_not_cuttable.py) continue ;;
    esac
    if [ $((count % shares)) -eq $((share - 1)) ]; then
      printf '%s\n' "$file"
    fi
    count=$((count + 1))
  done
}

if [ -z "$part" ] || [ "$part" = constraints ]; then
  suite "the constraint tests" tests/test_constraints_*.py tests/test_not_cuttable.py
fi
if [ -z "$part" ]; then
  suite "the tests marked e2e" -m e2e \
    "--ignore-glob=tests/test_constraints_*.py" --ignore=tests/test_not_cuttable.py
fi
if [ -n "$share" ]; then
  # Unquoted on purpose: one argument a file, and no test file's name holds a space.
  # shellcheck disable=SC2046
  suite "the tests marked e2e, share $share of $shares" -m e2e $(shared_out)
fi
if [ -n "$timing" ] && { [ -z "$part" ] || [ "$part" = timing ]; }; then
  suite "the tests marked timing" -m timing
fi
