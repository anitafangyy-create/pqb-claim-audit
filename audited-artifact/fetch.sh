#!/usr/bin/env bash
# Fetch the audited artefact at the exact commit the audit was performed against,
# then verify the tree hash. Does not modify anything outside the target directory.
#
#   bash audited-artifact/fetch.sh [target]        default target: audited-artifact/pqb
#
set -eu
COMMIT=e99da3d2ed5d7e248bfdadb6f935ca837214572d
TREE=4b5170baa4e75089263ca5022de54da093c2c3d7
URL=https://github.com/fireblocks-labs/pqb.git

here="$(cd "$(dirname "$0")" && pwd)"
target="${1:-$here/pqb}"

if [ -e "$target" ]; then
  echo "target already exists: $target" >&2
  echo "remove it, or pass another path" >&2
  exit 2
fi

echo "fetching $URL @ $COMMIT"
mkdir -p "$target"
git -C "$target" init -q
git -C "$target" remote add origin "$URL"
git -C "$target" fetch -q --depth 1 origin "$COMMIT"
git -C "$target" checkout -q FETCH_HEAD

got_commit="$(git -C "$target" rev-parse HEAD)"
got_tree="$(git -C "$target" rev-parse 'HEAD^{tree}')"
echo "commit: $got_commit"
echo "tree:   $got_tree"

status=0
[ "$got_commit" = "$COMMIT" ] || { echo "COMMIT MISMATCH (expected $COMMIT)" >&2; status=1; }
[ "$got_tree" = "$TREE" ]     || { echo "TREE MISMATCH (expected $TREE)" >&2; status=1; }
[ "$status" -eq 0 ] && echo "pin verified"
exit "$status"
