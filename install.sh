#!/usr/bin/env bash
set -euo pipefail
umask 077
src=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
[[ $EUID -eq 0 ]] || { echo "Run install.sh with sudo." >&2; exit 1; }
version=local
check=0
enable_updates=1
update=0
case "${1:-}" in
    --upgrade)
        [[ $# -eq 2 && $2 =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || exit 2
        version=$2
        update=1
        ;;
    --check) [[ $# -eq 1 ]] || exit 2; check=1 ;;
    --no-auto-update) [[ $# -eq 1 ]] || exit 2; enable_updates=0 ;;
    "") ;;
    *) echo "Usage: sudo bash install.sh [--check | --no-auto-update]" >&2; exit 2 ;;
esac
for cmd in python3 ip curl flock systemctl; do
    command -v "$cmd" >/dev/null || { echo "Missing required command: $cmd" >&2; exit 1; }
done
if (( ! check )); then command -v git >/dev/null || { echo "Install Git first." >&2; exit 1; }; fi
[[ -d /run/systemd/system ]] || { echo "This installer requires systemd." >&2; exit 1; }
systemctl is-active --quiet sing-box.service || { echo "Start your configured sing-box gateway first." >&2; exit 1; }
if (( ! update && ! check )) && [[ -d "$src/.git" ]]; then
    tag=$(git -c safe.directory="$src" -C "$src" describe --exact-match --tags HEAD 2>/dev/null || true)
    if [[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then version=$tag; fi
fi
if (( ! check )); then
    exec 9>/run/lock/sbui-install.lock
    flock -n 9 || { echo "Another VPN Router installation is running." >&2; exit 1; }
fi
if (( update )) && [[ -f /opt/sbui/VERSION ]]; then
    current=$(cat /opt/sbui/VERSION)
    if [[ $current =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] &&
       [[ $current == "$version" || $(printf '%s\n' "$current" "$version" | sort -V | tail -1) != "$version" ]]; then
        exit 0
    fi
fi

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
binary=$(command -v sing-box || true)
[[ -n $binary ]] || { echo "Install sing-box 1.14 before running this installer." >&2; exit 1; }
app=(app.py generate.py vpnlib.py state.py index.html dashboard.js catalog.json)
obsolete=(/opt/sbui/devices.py /opt/sbui/devices.js)
legacy=0
for path in "${obsolete[@]}"; do
    if [[ -e $path || -L $path ]]; then legacy=1; fi
done
units=(sbui.service sbui-apply.service sbui-apply.path sbui-update.service sbui-update.timer)
python3 "$src/prepare.py" "$stage" "$binary" "${SBUI_PORT:-8090}"
# Reuse local settings on upgrades. Only source a file writable by root.
if [[ -f /etc/sbui/runtime.env ]]; then
    [[ $(stat -c '%u' /etc/sbui/runtime.env) == 0 &&
       $(find /etc/sbui/runtime.env -perm /022 -print) == "" &&
       ! -L /etc/sbui/runtime.env ]]
    cp /etc/sbui/runtime.env "$stage/runtime.env"
fi
set -a
while IFS='=' read -r key value; do
    case "$key" in
        SBUI_LISTEN|SBUI_LAN|SBUI_INTERFACE|SBUI_TUN|SBUI_GATEWAY|SBUI_PORT|SBUI_SING_BOX)
            export "$key=$value"
            ;;
    esac
done < "$stage/runtime.env"
set +a
"$SBUI_SING_BOX" check -c /etc/sing-box/config.json
for file in "${app[@]}"; do install -m 0644 "$src/sbui/$file" "$stage/$file"; done
python3 -m py_compile "$stage/"*.py
# Missing selection is valid on a fresh WebUI. The generator treats it as an empty list.
python3 -I "$stage/generate.py" --check
if (( check )); then
    echo "Gateway and candidate WebUI passed preflight."
    exit 0
fi

backup=$(mktemp -d /var/backups/sbui-install-XXXXXXXX)
declare -a snapshot=() missing=()
for path in "${app[@]/#/opt/sbui/}" "${obsolete[@]}" /opt/sbui/{VERSION,update.sh} \
            "${units[@]/#/etc/systemd/system/}" /etc/sbui/{runtime.env,web-password} \
            /var/lib/sbui/{clash_secret,selection.json}; do
    if [[ -e $path || -L $path ]]; then snapshot+=("${path#/}"); else missing+=("$path"); fi
done
# Snapshot code and configuration before changing files. Private data stay root-readable locally.
if (( ${#snapshot[@]} )); then
    tar --acls --xattrs -czf "$backup/files.tar.gz" -C / "${snapshot[@]}"
    tar -tzf "$backup/files.tar.gz" >/dev/null
fi
printf '%s\n' "${missing[@]}" > "$backup/new-paths"
web_active=$(systemctl is-active sbui.service || true)
path_active=$(systemctl is-active sbui-apply.path || true)
web_enabled=$(systemctl is-enabled sbui.service 2>/dev/null || true)
path_enabled=$(systemctl is-enabled sbui-apply.path 2>/dev/null || true)
timer_enabled=$(systemctl is-enabled sbui-update.timer 2>/dev/null || true)

restore() {
    local rc=$?
    trap - EXIT
    if (( rc )); then
        echo "Install failed. Restoring snapshot $backup." >&2
        set +e
        systemctl stop sbui.service sbui-apply.path
        [[ $web_enabled == enabled ]] || systemctl disable sbui.service 2>/dev/null
        [[ $path_enabled == enabled ]] || systemctl disable sbui-apply.path 2>/dev/null
        [[ $timer_enabled == enabled ]] || systemctl disable --now sbui-update.timer 2>/dev/null
        if (( ${#missing[@]} )); then rm -f -- "${missing[@]}"; fi
        if [[ -f $backup/files.tar.gz ]]; then tar --acls --xattrs -xzf "$backup/files.tar.gz" -C /; fi
        systemctl daemon-reload
        [[ $path_active != active ]] || systemctl start sbui-apply.path
        [[ $web_active != active ]] || systemctl start sbui.service
    fi
    rm -rf -- "$stage"
    exit "$rc"
}
trap restore EXIT
systemctl stop sbui-apply.path sbui.service 2>/dev/null || true
# Wait for an in-flight generator before replacing its Python modules.
for ((attempt=0; attempt<60; attempt++)); do
    activity=$(systemctl show -p ActiveState --value sbui-apply.service)
    [[ $activity == activating || $activity == active ]] || break
    sleep 1
done
(( attempt < 60 ))

id sbui >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/sbui --shell /usr/sbin/nologin sbui
install -d -m 0755 /opt/sbui
install -d -o root -g sbui -m 0750 /etc/sbui
install -d -o sbui -g sbui -m 0750 /var/lib/sbui
for file in "${app[@]}"; do install -m 0644 "$stage/$file" "/opt/sbui/$file"; done
for unit in "${units[@]}"; do install -m 0644 "$src/systemd/$unit" "/etc/systemd/system/$unit"; done
install -m 0755 "$src/update.sh" /opt/sbui/update.sh
rm -f -- "${obsolete[@]}"
if [[ ! -e /etc/sbui/runtime.env ]]; then install -m 0640 "$stage/runtime.env" /etc/sbui/runtime.env; fi
if [[ ! -e /etc/sbui/web-password ]]; then install -m 0640 -o root -g sbui "$stage/web-password" /etc/sbui/web-password; fi
if [[ ! -e /var/lib/sbui/clash_secret ]]; then install -m 0640 -o root -g sbui "$stage/clash_secret" /var/lib/sbui/clash_secret; fi
if [[ ! -e /var/lib/sbui/selection.json ]]; then
    printf '{"services":[],"custom_domains":[]}\n' > "$stage/selection.json"
    install -m 0640 -o sbui -g sbui "$stage/selection.json" /var/lib/sbui/selection.json
fi

systemctl daemon-reload
systemctl enable --now sbui.service sbui-apply.path
curl --noproxy '*' -fsS --retry 5 --retry-connrefused --retry-delay 1 --max-time 3 \
    "http://$SBUI_LISTEN:$SBUI_PORT/healthz" >/dev/null
code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' --max-time 3 "http://$SBUI_LISTEN:$SBUI_PORT/api/state")
[[ $code == 401 ]]
printf '%s\n' "$version" > "$stage/VERSION"
install -m 0644 "$stage/VERSION" /opt/sbui/VERSION
if (( ! update && enable_updates )); then systemctl enable --now sbui-update.timer; fi
if (( legacy )); then
    # The global generator skips the restart if the effective configuration is unchanged.
    systemctl start sbui-apply.service
fi
echo "VPN Router $version: http://$SBUI_LISTEN:$SBUI_PORT/"
echo "Read the generated login password with: sudo cat /etc/sbui/web-password"
echo "Local backup: $backup"
