#!/usr/bin/env bash
# One command for each lane (04, Requirement 7; D83n).
#
#   scripts/lane.sh gate              # the unit gate: scripts/verify.sh, whole
#   scripts/lane.sh image             # the image's five steps: scripts/image_lane.sh
#   scripts/lane.sh run '<command>'   # any one command, on the tree as it is
#
# With VALVUR_LANE_REMOTE unset, the lane runs on this machine and says so in its
# first line. Set, it names a command that runs its one argument, a shell script, on
# a remote Linux machine, and the lane runs there instead.
#
# The tree travels as it is. The remote machine clones the repository this one calls
# `origin` and checks out the commit of `origin/main` this tree stands on. Everything
# since goes as one binary patch: committed, uncommitted and untracked files alike,
# and nothing git ignores. The patch is compressed and sent inside the command; one
# too large for a command goes ahead in pieces, which the last command joins. There
# the patch is applied to the index of a fresh temporary folder, which is removed
# when the lane ends. Nothing is pushed, and nothing is committed or signed there.
#
# A remote runner may carry only so much output back, so the lane prints the last
# VALVUR_LANE_TAIL lines of what the command said (40 unless set), then how it ended.
#
#   VALVUR_LANE_REMOTE        the remote runner; unset, the lane runs here
#   VALVUR_LANE_REPOSITORY    where the remote machine clones from, if not `origin`
#   VALVUR_LANE_PIECE_BYTES   the most one command carries of the patch (60000)
#   VALVUR_LANE_TAIL          how many closing lines come back (40)
set -uo pipefail

cd "$(dirname "$0")/.."

usage() {
  echo "usage: scripts/lane.sh gate | image | run '<command>'" >&2
  exit 2
}

lane="${1:-}"
[ $# -gt 0 ] && shift
case "$lane" in
  gate)  [ $# -eq 0 ] || usage; command="scripts/verify.sh" ;;
  image) [ $# -eq 0 ] || usage; command="scripts/image_lane.sh" ;;
  run)   [ $# -eq 1 ] || usage; command="$1" ;;
  *)     usage ;;
esac

if [ -z "${VALVUR_LANE_REMOTE:-}" ]; then
  echo "lane $lane: no remote runner is set (VALVUR_LANE_REMOTE); running here"
  bash -c "$command"
  exit $?
fi

piece="${VALVUR_LANE_PIECE_BYTES:-60000}"
closing="${VALVUR_LANE_TAIL:-40}"

base=$(git merge-base HEAD origin/main) || {
  echo "lane $lane: this tree does not stand on origin/main; fetch it first" >&2
  exit 2
}
url="${VALVUR_LANE_REPOSITORY:-$(git remote get-url origin)}"
case "$url" in
  # The remote machine holds no key of ours: `git@host:path` is read over https.
  git@*:*) host="${url#git@}"; url="https://${host%%:*}/${url#*:}" ;;
esac

work=$(mktemp -d) || exit 2
trap 'rm -rf "$work"' EXIT

# The tree as it is, against the base, through an index of our own: the developer's
# index is not touched, and what git ignores is left behind.
cp "$(git rev-parse --git-path index)" "$work/index" 2>/dev/null \
  || GIT_INDEX_FILE="$work/index" git read-tree HEAD
GIT_INDEX_FILE="$work/index" git add -A
GIT_INDEX_FILE="$work/index" git diff --cached --binary "$base" > "$work/patch"
size=$(wc -c < "$work/patch" | tr -d ' ')
gzip -9 -c "$work/patch" | base64 | tr -d '\n' > "$work/patch.b64"
packed=$(wc -c < "$work/patch.b64" | tr -d ' ')

id="$(date +%s)-$$-$RANDOM"
head_of_script() {
  cat <<EOF
export PATH="\$HOME/.local/bin:\$PATH" PYTHONDONTWRITEBYTECODE=1
lane_work="\${TMPDIR:-/tmp}/valvur-lane-$id"
EOF
}

# $VALVUR_LANE_REMOTE is a command and its own arguments: split on purpose.
# shellcheck disable=SC2086
remote() { $VALVUR_LANE_REMOTE "$1"; }

in_pieces=0
if [ "$size" -gt 0 ] && [ "$packed" -gt "$piece" ]; then
  in_pieces=1
  split -b "$piece" "$work/patch.b64" "$work/piece."
  for part in "$work"/piece.*; do
    remote "$(head_of_script; echo "mkdir -p \"\$lane_work\" && printf %s '$(cat "$part")' >> \"\$lane_work/patch.b64\"")" \
      > /dev/null || {
        echo "lane $lane: a piece of the patch did not arrive" >&2
        remote "$(head_of_script; echo 'rm -rf "$lane_work"')" > /dev/null 2>&1
        exit 2
      }
  done
fi

{
  head_of_script
  cat <<EOF
trap 'rm -rf "\$lane_work"' EXIT
mkdir -p "\$lane_work" || exit 2
git clone -q --no-checkout '$url' "\$lane_work/tree" && cd "\$lane_work/tree" && git checkout -q --detach $base \\
  || { echo "lane $lane: the base $base could not be checked out from $url"; exit 2; }
EOF
  if [ "$size" -gt 0 ]; then
    if [ "$in_pieces" = 1 ]; then
      cat <<EOF
[ "\$(wc -c < "\$lane_work/patch.b64" | tr -d ' ')" = "$packed" ] || { echo "lane $lane: the patch arrived short"; exit 2; }
base64 -d < "\$lane_work/patch.b64" | gunzip | git apply --index || { echo "lane $lane: the patch did not apply"; exit 2; }
EOF
    else
      echo "base64 -d <<'VALVUR_LANE_PATCH' | gunzip | git apply --index || { echo \"lane $lane: the patch did not apply\"; exit 2; }"
      cat "$work/patch.b64"; echo
      echo "VALVUR_LANE_PATCH"
    fi
  fi
  cat <<EOF
echo "lane $lane: on \$(git rev-parse --short HEAD), with \$(git diff --cached --shortstat | sed 's/^ *//')"
( $command ) > "\$lane_work/said" 2>&1
lane_ended=\$?
tail -n $closing "\$lane_work/said"
echo "lane $lane: ended \$lane_ended"
exit \$lane_ended
EOF
} > "$work/script"

remote "$(cat "$work/script")" > "$work/back" 2>&1
ran=$?
ended=$(sed -n "s/^lane $lane: ended \([0-9][0-9]*\)$/\1/p" "$work/back" | tail -n 1)
# What came back, without the line on how it ended and without the empty lines a runner
# may close with: the command's own last line is the lane's.
grep -v "^lane $lane: ended [0-9][0-9]*$" "$work/back" \
  | awk '{ line[NR] = $0 } NF { last = NR } END { for (i = 1; i <= last; i++) print line[i] }'
if [ -z "$ended" ]; then
  echo "lane $lane: the remote runner ended $ran before the command did" >&2
  [ "$ran" -ne 0 ] && exit "$ran"
  exit 1
fi
exit "$ended"
