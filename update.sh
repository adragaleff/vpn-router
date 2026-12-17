#!/usr/bin/env bash
set -euo pipefail
export GIT_TERMINAL_PROMPT=0
remote=https://github.com/adragaleff/vpn-router.git
version_file=/opt/sbui/VERSION
current=$(cat "$version_file")
tag_pattern='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

# The updater accepts stable tags only, and compares versions numerically.
tags=$(git ls-remote --tags --refs "$remote")
latest=$(awk '{sub("^refs/tags/", "", $2); print $2}' <<< "$tags" |
    { grep -E "$tag_pattern" || true; } | sort -V | tail -n 1)
[[ -n $latest && $latest != "$current" ]] || exit 0
if [[ $current =~ $tag_pattern ]]; then
    [[ $(printf '%s\n' "$current" "$latest" | sort -V | tail -n 1) == "$latest" ]] || exit 0
fi
expected=$(awk -v ref="refs/tags/$latest" '$2 == ref {print $1}' <<< "$tags")
workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
git -C "$workspace" init -q
git -C "$workspace" fetch -q --depth=1 "$remote" "refs/tags/$latest:refs/tags/$latest"
[[ $(git -C "$workspace" rev-parse "refs/tags/$latest") == "$expected" ]]
git -C "$workspace" checkout -q --detach "refs/tags/$latest^{commit}"
test -f "$workspace/install.sh"
bash "$workspace/install.sh" --upgrade "$latest"
