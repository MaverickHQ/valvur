#!/usr/bin/env bash
# The image lane's five steps (04, Requirement 7.2), started by `scripts/lane.sh image`.
#
# The build, the data, the image gate, valvur's scan of itself and the container
# suites, each as CI runs it, on the image this tree builds. Each step ends in one
# line, `image lane: <step>: passed in <n> s`, and the five lines close what the lane
# prints, so a remote runner that carries back only the last lines carries those.
#
# The build comes first: refreshing the data needs an image to fetch the database
# with, and a machine that has never built one has none. The data comes before the
# image gate: a database a day old has missed an advisory the gate would have stopped.
#
# A step that fails is named with how it ended, and its last lines are printed under
# its name. The three checks do not need each other, so each runs whatever the others
# found. They do need the image and the data: after a failed build or a failed
# refresh they are not run, and say which step they waited for. The lane ends 1 when
# a step failed or was not run.
#
#   VALVUR_CACHE   the folder whose `valvur` folder is the cache, if not the default
set -uo pipefail

cd "$(dirname "$0")/.."

export VALVUR_IMAGE=valvur:dev PYTHONDONTWRITEBYTECODE=1
# Where valvur itself keeps the data: `valvur` under VALVUR_CACHE, or under
# XDG_CACHE_HOME, or under ~/.cache.
cache="${VALVUR_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}}/valvur"
work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT

build() {
  uv sync -q --extra dev --locked || return
  local version
  version=$(uv run -q python -c 'import valvur; print(valvur.__version__)') || return
  # The same two values CI gives the build: the commit's time and the tree's version.
  SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" VALVUR_VERSION="$version" \
    docker buildx bake dev
}

data() { uv run -q valvur update; }

image_gate() {
  # The image's own Trivy over its own root filesystem, with no network, then the
  # owner's acceptances: the two commands CI's image job runs.
  docker run --rm --network none -v "$cache/trivy:/db:ro" \
    --entrypoint trivy valvur:dev rootfs --cache-dir /db --cache-backend memory \
    --skip-db-update --skip-java-db-update --offline-scan --format json \
    --scanners vuln --quiet / > "$work/image-scan.json" || return
  uv run -q python scripts/image_gate.py "$work/image-scan.json" --out "$work/image-gate.json"
}

self_scan() {
  uv run -q valvur scan . --profile full || return
  uv run -q valvur gate . --fail-on any --no-inconclusive
}

suites() { scripts/container_suites.sh .venv/bin/python --timing; }

lines=()
failed=0
waits=""

# step <its name> <its function> [needed]: run it, keep what it said, and its one line.
step() {
  local name="$1" run="$2" needed="${3:-}" started=$SECONDS ended
  if [ -n "$waits" ]; then
    lines+=("image lane: $name: not run, $waits failed")
    failed=1
    return
  fi
  "$run" > "$work/said" 2>&1
  ended=$?
  if [ "$ended" -eq 0 ]; then
    lines+=("image lane: $name: passed in $((SECONDS - started)) s")
    return
  fi
  failed=1
  lines+=("image lane: $name: FAILED, ended $ended in $((SECONDS - started)) s")
  echo "--- $name, its last lines ---"
  tail -n 15 "$work/said"
  [ -n "$needed" ] && waits="$name"
}

step "the build" build needed
step "the data" data needed
step "the image gate" image_gate
step "valvur's scan of itself" self_scan
step "the container suites" suites

printf '%s\n' "${lines[@]}"
exit "$failed"
