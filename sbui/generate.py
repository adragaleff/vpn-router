#!/usr/bin/env python3
"""Builds /etc/sing-box/config.json from base.json + the UI selection + the VPN servers.

Runs as root from sbui-apply.service. Validates the new config with
`sing-box check`, restarts sing-box and rolls back if it fails to come up.

VPN servers live in /var/lib/sbui/vpn.json (edited from the UI). When the file
exists, the tunnel outbounds of base.json are replaced by its servers and the
"proxy" group is rebuilt (urltest = fastest, selector = chosen by hand).

  generate.py           apply (sbui-apply.service)
  generate.py --check   build and `sing-box check` only, nothing is written or restarted
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I не кладёт каталог скрипта в sys.path
import devices
import vpnlib  # noqa: E402

SB = os.environ.get("SBUI_SING_BOX", "/usr/local/bin/sing-box")
ETC = "/etc/sing-box"
BASE = ETC + "/base.json"
CONF = ETC + "/config.json"
CUSTOM = ETC + "/custom.json"
CATALOG = "/opt/sbui/catalog.json"
VAR = "/var/lib/sbui"
SELECTION = VAR + "/selection.json"
VPN = VAR + "/vpn.json"
STATUS = VAR + "/status.json"

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
PLACEHOLDER = "placeholder.invalid"
KEEP_TYPES = ("direct", "block", "dns")


def rule_set_tag(url):
    name = url.rsplit("/", 1)[1].removesuffix(".srs").removeprefix("geosite-")
    src = "itdog" if "itdoginfo" in url else "geo"
    return src + "-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def dedup(items):
    return list(dict.fromkeys(items))


def write_json(path, data, mode):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def write_status(ok, message, services=None, domains=None, vpn=None):
    devices.save(STATUS, {
        "ok": ok,
        "message": message,
        "time": int(time.time()),
        "services": services or [],
        "custom_domains": domains or [],
        "vpn": vpn,
    }, 0o644)


def apply_vpn(cfg, servers, group):
    """Серверы туннеля и группа proxy из vpn.json; служебные outbounds (direct и т.п.) остаются из base.json."""
    old_group = next((o for o in cfg["outbounds"] if o.get("tag") == "proxy"), {})
    if group["type"] == "urltest" and old_group.get("type") == "urltest":
        for k in ("url", "interval", "tolerance", "idle_timeout"):
            if k in old_group:
                group[k] = old_group[k]
    keep = [o for o in cfg["outbounds"] if o.get("type") in KEEP_TYPES]
    # серверы, что уже были в base.json, — на прежних местах, новые — следом (порядок внутри группы задаёт UI)
    was = {o.get("tag"): i for i, o in enumerate(cfg["outbounds"])}
    servers = sorted(servers, key=lambda o: was.get(o.get("tag"), len(was)))
    cfg["outbounds"] = servers + [group] + keep


def build(base, catalog, selection, vpn=None):
    services = {s["id"]: s for s in catalog["services"]}
    chosen = [i for i in dedup(selection.get("services", [])) if i in services]
    domains = dedup(d.strip().lower().lstrip(".") for d in selection.get("custom_domains", []))
    domains = [d for d in domains if DOMAIN_RE.match(d)][:500]

    remote, inline, route_tags, dns_tags = {}, {}, [], []
    for sid in chosen:
        if "domains" in services[sid]:
            tag = "svc-" + sid
            inline[tag] = services[sid]["domains"]
            route_tags.append(tag)
            dns_tags.append(tag)
            continue
        for url in services[sid]["route"]:
            remote[rule_set_tag(url)] = url
            route_tags.append(rule_set_tag(url))
        for url in services[sid]["dns"]:
            remote[rule_set_tag(url)] = url
            dns_tags.append(rule_set_tag(url))

    cfg = json.loads(json.dumps(base))
    if vpn is not None:
        apply_vpn(cfg, *vpn)
    route = cfg["route"]
    route["rule_set"] = [r for r in route["rule_set"] if r.get("type") == "local"] + [
        {
            "tag": tag,
            "type": "remote",
            "format": "binary",
            "url": url,
            "http_client": {"detour": "proxy"},
            "update_interval": "24h",
        }
        for tag, url in remote.items()
    ] + [
        {"tag": tag, "type": "inline", "rules": [{"domain_suffix": domains}]}
        for tag, domains in inline.items()
    ]
    # QUIC over the VLESS-WS tunnel tends to stall half-way (thumbnails hang),
    # so reject UDP/443 for proxied services and let clients fall back to TCP.
    proxied = dedup(route_tags) + ["custom"]
    rules = [r for r in route["rules"] if not (r.get("action") == "reject" and r.get("port") == 443)]
    for i, rule in enumerate(rules):
        if rule.get("outbound") == "proxy" and "rule_set" in rule:
            rule["rule_set"] = proxied
            rules.insert(i, {"rule_set": proxied, "network": "udp", "port": 443, "action": "reject"})
            break
    route["rules"] = rules
    for rule in cfg["dns"]["rules"]:
        if rule.get("server") in ("dns-remote", "dns-fake") and "rule_set" in rule:
            rule["rule_set"] = dedup(dns_tags) + ["custom"]

    custom = {"version": 3, "rules": [{"domain_suffix": domains or [PLACEHOLDER]}]}
    return cfg, custom, chosen, domains


def restart_ok():
    subprocess.run(["systemctl", "restart", "sing-box"], check=False)
    for _ in range(20):
        time.sleep(1)
        r = subprocess.run(["systemctl", "is-active", "sing-box"], capture_output=True, text=True)
        if r.stdout.strip() == "active":
            time.sleep(3)
            r = subprocess.run(["systemctl", "is-active", "sing-box"], capture_output=True, text=True)
            return r.stdout.strip() == "active"
    return False


def load_vpn():
    """(servers, group, summary) из vpn.json или None, если файла нет. ValueError — если файл неверный."""
    if not os.path.exists(VPN):
        return None
    with open(VPN) as f:
        vpn = json.load(f)
    servers, group, errors = vpnlib.validate(vpn)
    if errors:
        raise ValueError("VPN-серверы: " + "; ".join(errors[:5]))
    summary = {"mode": vpn.get("mode", "urltest"), "servers": [s["tag"] for s in servers], "default": group.get("default")}
    return servers, group, summary


def main():
    check_only = "--check" in sys.argv
    try:
        with open(BASE) as f:
            base = json.load(f)
        with open(CATALOG) as f:
            catalog = json.load(f)
        selection = devices.load(SELECTION, {"services": [], "custom_domains": []})
        profiles = devices.read()
        vpn = load_vpn()
    except (OSError, ValueError) as e:
        if check_only:
            sys.exit("ошибка: %s" % e)
        write_status(False, "Не применено: %s" % e)
        return

    cfg, custom, chosen, domains = build(base, catalog, selection, vpn[:2] if vpn else None)
    summary = vpn[2] if vpn else None
    devices.rule_sets(cfg, profiles)

    if check_only:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(cfg, f)
        try:
            check = subprocess.run([SB, "check", "-c", f.name], capture_output=True, text=True)
        finally:
            os.remove(f.name)
        print("sing-box check:", "OK" if check.returncode == 0 else "ERROR (run sing-box check locally for details)")
        sys.exit(check.returncode)

    with open(CONF) as f:
        current = json.load(f)
    with open(CUSTOM) as f:
        current_custom = json.load(f)
    if current == cfg and current_custom == custom:
        devices.report(profiles, True, "Применено")
        write_status(True, "Применено", chosen, domains, summary)
        return

    shutil.copy2(CONF, CONF + ".prev")
    shutil.copy2(CUSTOM, CUSTOM + ".prev")
    write_json(CONF + ".new", cfg, 0o600)

    check = subprocess.run([SB, "check", "-c", CONF + ".new"], capture_output=True, text=True)
    if check.returncode != 0:
        os.remove(CONF + ".new")
        devices.report(profiles, False, "Конфиг отклонён sing-box. Продолжают работать прежние правила.")
        write_status(False, "Конфиг не прошёл проверку, оставлен прежний: " + (check.stderr or check.stdout).strip()[-400:],
                     chosen, domains, summary)
        return

    os.replace(CONF + ".new", CONF)
    write_json(CUSTOM, custom, 0o644)

    if restart_ok():
        devices.report(profiles, True, "Применено")
        write_status(True, "Применено", chosen, domains, summary)
        return

    os.replace(CONF + ".prev", CONF)
    os.replace(CUSTOM + ".prev", CUSTOM)
    restored = restart_ok()
    devices.report(profiles, False, "Восстановлены прежние правила" if restored else "Прежний конфиг восстановлен, sing-box не запустился")
    write_status(False, "sing-box не запустился с новыми настройками, вернул прежние. ", chosen, domains, summary)


if __name__ == "__main__":
    main()
