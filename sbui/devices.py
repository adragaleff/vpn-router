
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import threading
import time

VAR = "/var/lib/sbui"
REQUEST = VAR + "/devices.json"
APPLIED = VAR + "/devices-applied.json"
PREVIOUS = VAR + "/devices-previous.json"
STATUS = VAR + "/devices-status.json"
LAN = ipaddress.IPv4Network(os.environ.get("SBUI_LAN", "127.0.0.0/8"))
LAN_IFACE = os.environ.get("SBUI_INTERFACE", "lo")
RESERVED = {str(LAN.network_address), str(LAN.broadcast_address),
            os.environ.get("SBUI_LISTEN", "127.0.0.1"), os.environ.get("SBUI_GATEWAY")}
MODES = ("GLOBAL", "CUSTOM", "DIRECT", "FULL VPN")
MAC = re.compile(r"(?:[a-f0-9]{2}:){5}[a-f0-9]{2}")
LOCAL_SUFFIXES = ["arpa", "home", "internal", "lan", "local", "localhost", "onion", "test", "invalid", "example"]
PUBLIC_DOMAIN_PATTERN = r"^.+\.[a-z][a-z0-9-]+\.?$"
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
FULL_VPN = ("Требуется интеграция с основным роутером: PBR по источнику, "
            "обработка IPv6, перехват DNS и проверка fail-open/fail-closed.")
LOCK = threading.Lock()


def load(path, default):
    try:
        with open(path) as stream:
            return json.load(stream)
    except FileNotFoundError:
        return default


def save(path, data, mode=0o644):
    with tempfile.NamedTemporaryFile(mode="w", dir=VAR, delete=False) as stream:
        temp = stream.name
        try:
            os.fchmod(stream.fileno(), mode)
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temp, path)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)


def profile_ip(value):
    ip = ipaddress.IPv4Address(value)
    if ip not in LAN or str(ip) in RESERVED:
        raise ValueError(f"Укажите IPv4 устройства из сети {LAN}")
    return str(ip)


def domain_name(value):
    if not isinstance(value, str):
        raise ValueError("Неверный домен")
    domain = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or labels[-1].isdigit() or not all(LABEL.fullmatch(x) for x in labels):
        raise ValueError("Неверный домен: " + value[:100])
    return domain


def validate(data):
    entries = data.get("devices") if isinstance(data, dict) else None
    if not isinstance(entries, list) or len(entries) > 128:
        raise ValueError("Допустимо до 128 управляемых устройств")
    result, ips = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k, ""), str) for k in ("ip", "name", "mac", "mode")):
            raise ValueError("Неверная запись устройства")
        ip = profile_ip(entry.get("ip", ""))
        mac = entry.get("mac", "").lower().strip()
        name = entry.get("name", "").strip()
        mode = entry.get("mode", "GLOBAL")
        inherit = entry.get("inherit", True)
        if mode == "FULL VPN":
            raise ValueError(FULL_VPN)
        if ip in ips or mac and not MAC.fullmatch(mac) or len(name) > 100 or mode not in MODES or type(inherit) is not bool:
            raise ValueError("Проверьте IP, MAC, имя и режим устройства")
        rules = entry.get("rules", [])
        if not isinstance(rules, list) or len(rules) > 100:
            raise ValueError("Допустимо до 100 правил на устройство")
        normalized, keys = [], set()
        for rule in rules:
            if not isinstance(rule, dict) or rule.get("action") not in ("DIRECT", "PROXY") or type(rule.get("suffix")) is not bool:
                raise ValueError("Неверное доменное правило")
            value = rule.get("domain")
            suffix = rule["suffix"]
            if isinstance(value, str) and value.strip() == "*":
                if rule["action"] != "PROXY":
                    raise ValueError("Для * разрешено только действие PROXY")
                domain, suffix = "*", True
            else:
                domain = domain_name(value)
            key = domain, suffix
            if key in keys:
                raise ValueError("Повтор правила для " + domain)
            keys.add(key)
            normalized.append({"domain": domain, "suffix": suffix, "action": rule["action"]})
        ips.add(ip)
        result.append(dict(ip=ip, mac=mac, name=name, mode=mode, inherit=inherit, rules=normalized))
    return {"devices": result}


def revision(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def read(path=REQUEST):
    return validate(load(path, {"devices": []}))


def neighbors():
    try:
        output = subprocess.run(["ip", "-j", "-s", "neigh", "show", "dev", LAN_IFACE],
                                capture_output=True, check=True, text=True, timeout=2).stdout
        entries = json.loads(output)
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    found = []
    for row in entries:
        mac = row.get("lladdr", "").lower()
        if not MAC.fullmatch(mac):
            continue
        try:
            ip = profile_ip(row.get("dst", ""))
        except ValueError:
            continue
        reachable = "REACHABLE" in row.get("state", [])
        age = row.get("confirmed") if reachable else None
        found.append({"ip": ip, "mac": mac, "reachable": reachable,
                      "last_seen": int(time.time()) - age if isinstance(age, int) else None})
    return found


def state():
    data = read()
    applied = read(APPLIED)
    current = revision(data)
    status = load(STATUS, {})
    if status.get("revision") != current:
        status = {"ok": True, "message": "Применено"} if data == applied else {"ok": None, "message": "Ожидает применения"}
    previous = load(PREVIOUS, None)
    return {**data, "revision": current, "neighbors": neighbors(), "status": status,
            "can_rollback": data != applied or previous is not None and validate(previous) != data,
            "full_vpn": {"available": False, "reason": FULL_VPN}}


def update(body, rollback=False):
    with LOCK:
        data = read()
        if body.get("revision") != revision(data):
            raise RuntimeError("Настройки изменились. Обновите список устройств.")
        if rollback:
            applied = read(APPLIED)
            target = applied if data != applied else read(PREVIOUS)
        else:
            target = validate(body)
        if len(json.dumps(target)) > 60 * 1024:
            raise ValueError("Слишком большой набор правил")
        if data != target:
            save(REQUEST, target)
        return revision(target)


def public_domain_rule(source, action):
    return {"type": "logical", "mode": "and",
            "rules": [source, {"domain_regex": [PUBLIC_DOMAIN_PATTERN]},
                      {"domain_suffix": LOCAL_SUFFIXES, "invert": True}],
            **action}


def rule_sets(config, profiles):
    dns = []
    routes = []
    dns_final = config["dns"]["final"]
    for entry in profiles["devices"]:
        if entry["mode"] == "GLOBAL":
            continue
        src = {"source_ip_cidr": [entry["ip"] + "/32"]}
        dns_src = {**src, "inbound": ["dns-in"]}
        tun_src = {**src, "inbound": ["tun-in"]}
        if entry["mode"] == "CUSTOM":
            ordered = sorted((rule for rule in entry["rules"] if rule["domain"] != "*"),
                             key=lambda rule: (-rule["domain"].count("."), rule["suffix"]))
            for rule in ordered:
                domain = {"domain_suffix" if rule["suffix"] else "domain": [rule["domain"]]}
                if rule["action"] == "PROXY":
                    dns.append({**dns_src, **domain, "query_type": ["HTTPS", "SVCB"],
                                "action": "predefined", "rcode": "NOERROR"})
                    dns.append({**dns_src, **domain, "query_type": ["A", "AAAA"], "server": "dns-fake", "rewrite_ttl": 60})
                    dns.append({**dns_src, **domain, "server": "dns-remote"})
                    routes.append({**tun_src, **domain, "network": "udp", "port": 443, "action": "reject"})
                    routes.append({**tun_src, **domain, "outbound": "proxy"})
                else:
                    dns.append({**dns_src, **domain, "server": dns_final, "rewrite_ttl": 60})
                    routes.append({**tun_src, **domain, "outbound": "direct"})
            if any(rule["domain"] == "*" for rule in entry["rules"]):
                dns.append(public_domain_rule({**dns_src, "query_type": ["HTTPS", "SVCB"]},
                                              {"action": "predefined", "rcode": "NOERROR"}))
                dns.append(public_domain_rule({**dns_src, "query_type": ["A", "AAAA"]},
                                              {"server": "dns-fake", "rewrite_ttl": 60}))
                dns.append(public_domain_rule(dns_src, {"server": "dns-remote"}))
                routes.append(public_domain_rule({**tun_src, "network": "udp", "port": 443},
                                                 {"action": "reject"}))
                routes.append(public_domain_rule(tun_src, {"outbound": "proxy"}))
            if entry["inherit"]:
                continue
        dns.append({**dns_src, "server": dns_final, "rewrite_ttl": 60})
        routes.append({**tun_src, "outbound": "direct"})
    if not dns:
        return
    config["dns"]["rules"][:0] = dns
    rules = config["route"]["rules"]
    before_global = next(i for i, rule in enumerate(rules) if "rule_set" in rule and rule.get("action") in ("reject", "route", None))
    rules[before_global:before_global] = routes


def report(profiles, ok, message):
    if ok:
        applied = read(APPLIED)
        if profiles != applied:
            save(PREVIOUS, applied)
            save(APPLIED, profiles)
    save(STATUS, {"revision": revision(profiles), "ok": ok, "message": message})
