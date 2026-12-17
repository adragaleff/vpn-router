#!/usr/bin/env bash
set -euo pipefail
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.autocrlf GIT_CONFIG_VALUE_0=false
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
repo="$root/repo"
mkdir "$repo" "$root/installed"
git -C "$repo" init -q
git -C "$repo" config user.email test@example.org
git -C "$repo" config user.name "Update test"
git -C "$repo" config commit.gpgsign false
git -C "$repo" config tag.gpgsign false
export SBUI_TEST_INSTALL="$root/installed"
cat > "$repo/install.sh" <<'SH'
set -eu
test "$1" = --upgrade
cp "$(dirname "$0")/index.html" "$SBUI_TEST_INSTALL/index.html"
printf '%s\n' "$2" > "$SBUI_TEST_INSTALL/VERSION"
SH
printf '<h1>Initial page</h1>\n' > "$repo/index.html"
git -C "$repo" add install.sh index.html
git -C "$repo" commit -qm initial
git -C "$repo" tag v1.2.0
cp "$repo/index.html" "$root/installed/index.html"
printf 'v1.2.0\n' > "$root/installed/VERSION"

cp sbui/index.html "$repo/index.html"
git -C "$repo" add index.html
git -C "$repo" commit -qm dashboard
git -C "$repo" tag v1.10.0
git -C "$repo" tag v1.99.0-rc.1
git -C "$repo" tag v1.9.9
git -C "$repo" tag v2.0.0-beta.1

# Redirect the production script's remote and version path into a temporary local fixture.
repo_path=$(cd "$repo" && pwd)
install_path=$(cd "$root/installed" && pwd)
sed "s|https://github.com/adragaleff/vpn-router.git|$repo_path|; s|/opt/sbui/VERSION|$install_path/VERSION|" update.sh > "$root/update.sh"
bash "$root/update.sh"
[[ $(cat "$root/installed/VERSION") == v1.10.0 ]]
cmp sbui/index.html "$root/installed/index.html"
printf 'v9.0.0\n' > "$root/installed/VERSION"
bash "$root/update.sh"
[[ $(cat "$root/installed/VERSION") == v9.0.0 ]]
echo "Tagged HTML update, prerelease exclusion, and downgrade protection passed."
