"""VPN servers for sbui: share links -> sing-box outbounds, validation, secret masking.

Used by app.py (user sbui: parse links, mask secrets for the browser) and by
generate.py (root: validate /var/lib/sbui/vpn.json before it reaches sing-box).
Standard library only.
"""
import base64
import copy
import json
import re
import secrets
from urllib.parse import parse_qs, unquote, urlsplit

MASK = "••••••"
SECRET_KEYS = {"uuid", "password", "private_key", "pre_shared_key", "auth", "auth_str"}
TYPES = {"vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls"}
RESERVED = {"proxy", "direct", "block", "dns", "dns-out", "tun-in", "dns-in"}
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$|^\[?[0-9a-fA-F:]+\]?$")
MAX_SERVERS = 20


class LinkError(ValueError):
    pass


# ------------------------------------------------------------------ ссылки -> outbound

def _b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode()


def _q(query):
    return {k: v[-1] for k, v in parse_qs(query, keep_blank_values=True).items()}


def _tag(fragment, kind, host):
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", unquote(fragment or "")).strip("-.")[:32]
    if not name or not TAG_RE.match(name):
        name = (kind + "-" + re.sub(r"[^A-Za-z0-9-]+", "-", host).strip("-"))[:32].strip("-.")
    return name if name.lower() not in RESERVED else name + "-1"


def _port(p):
    try:
        port = int(p)
    except (TypeError, ValueError):
        raise LinkError("в ссылке нет порта или он не число") from None
    if not 0 < port < 65536:
        raise LinkError("порт вне диапазона 1–65535")
    return port


def _tls(q, host, default_on=False, alpn=None):
    sec = q.get("security", "tls" if default_on else "")
    if sec not in ("tls", "reality", "xtls"):
        return None
    tls = {"enabled": True, "server_name": q.get("sni") or q.get("peer") or host}
    if q.get("alpn"):
        tls["alpn"] = [a for a in q["alpn"].split(",") if a]
    elif alpn:
        tls["alpn"] = alpn
    if q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true"):
        tls["insecure"] = True
    if q.get("fp"):
        tls["utls"] = {"enabled": True, "fingerprint": q["fp"]}
    if sec == "reality":
        tls["reality"] = {"enabled": True, "public_key": q.get("pbk", ""), "short_id": q.get("sid", "")}
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
    return tls


def _quic_tls(q, host):
    """Hysteria2/TUIC работают поверх QUIC: uTLS и Reality там не поддерживаются."""
    tls = _tls({**q, "security": "tls"}, host, alpn=["h3"])
    tls.pop("utls", None)
    tls.pop("reality", None)
    return tls


def _transport(q):
    net = q.get("type") or q.get("net") or "tcp"
    if net == "ws":
        t = {"type": "ws", "path": q.get("path") or "/"}
        if q.get("host"):
            t["headers"] = {"Host": q["host"]}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": q.get("serviceName") or q.get("path") or ""}
    if net in ("httpupgrade", "http-upgrade"):
        t = {"type": "httpupgrade", "path": q.get("path") or "/"}
        if q.get("host"):
            t["host"] = q["host"]
        return t
    if net in ("http", "h2"):
        t = {"type": "http", "path": q.get("path") or "/"}
        if q.get("host"):
            t["host"] = [q["host"]]
        return t
    if net in ("tcp", "raw", ""):
        return None
    raise LinkError(f"транспорт {net} не поддерживается")


def parse_link(link):
    """vless:// hysteria2:// hy2:// trojan:// ss:// vmess:// tuic:// -> outbound sing-box."""
    link = (link or "").strip()
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vmess":
        return _vmess(link)
    if scheme == "ss":
        return _ss(link)
    u = urlsplit(link)
    host, q = u.hostname or "", _q(u.query)
    if not host:
        raise LinkError("в ссылке нет адреса сервера")
    port = _port(u.port if u.port else None)
    user = unquote(u.username or "")
    if scheme == "vless":
        if not user:
            raise LinkError("в ссылке vless нет uuid")
        ob = {"type": "vless", "server": host, "server_port": port, "uuid": user, "packet_encoding": "xudp"}
        if q.get("flow"):
            ob["flow"] = q["flow"]
    elif scheme in ("hysteria2", "hy2"):
        pw = unquote(u.netloc.rsplit("@", 1)[0]) if "@" in u.netloc else ""
        if not pw:
            raise LinkError("в ссылке hysteria2 нет пароля")
        ob = {"type": "hysteria2", "server": host, "server_port": port, "password": pw}
        if q.get("obfs"):
            ob["obfs"] = {"type": q["obfs"], "password": q.get("obfs-password", "")}
        ob["tls"] = _quic_tls(q, host)
        ob["tag"] = _tag(u.fragment, "hy2", host)
        return ob
    elif scheme == "trojan":
        if not user:
            raise LinkError("в ссылке trojan нет пароля")
        ob = {"type": "trojan", "server": host, "server_port": port, "password": user}
        q.setdefault("security", "tls")
    elif scheme == "tuic":
        uid, _, pw = unquote(u.netloc.rsplit("@", 1)[0]).partition(":")
        if not uid or not pw:
            raise LinkError("в ссылке tuic нужны uuid:password")
        ob = {"type": "tuic", "server": host, "server_port": port, "uuid": uid, "password": pw,
              "congestion_control": q.get("congestion_control", "bbr")}
        ob["tls"] = _quic_tls(q, host)
        ob["tag"] = _tag(u.fragment, "tuic", host)
        return ob
    else:
        raise LinkError(f"схема {scheme}:// не поддерживается (нужна vless, hysteria2, trojan, ss, vmess, tuic)")
    tls = _tls(q, host)
    if tls:
        ob["tls"] = tls
    tr = _transport(q)
    if tr:
        ob["transport"] = tr
    ob["tag"] = _tag(u.fragment, ob["type"], host)
    return ob


def _ss(link):
    body, _, frag = link[5:].partition("#")
    body = body.split("?", 1)[0].split("/?", 1)[0].rstrip("/")
    if "@" in body:
        cred, _, hostport = body.rpartition("@")
        if ":" not in cred:
            cred = _b64(cred)
    else:
        cred, _, hostport = _b64(body).rpartition("@")
    method, _, pw = unquote(cred).partition(":")
    host, _, port = hostport.rpartition(":")
    host = host.strip("[]")
    if not method or not pw or not host:
        raise LinkError("ссылка ss не разобрана: нужен метод:пароль@адрес:порт")
    return {"type": "shadowsocks", "tag": _tag(frag, "ss", host), "server": host, "server_port": _port(port),
            "method": method, "password": pw}


def _vmess(link):
    try:
        v = json.loads(_b64(link[8:]))
    except (ValueError, UnicodeDecodeError):
        raise LinkError("ссылка vmess не разобрана (ожидается base64 JSON)") from None
    host = str(v.get("add") or "")
    if not host or not v.get("id"):
        raise LinkError("в ссылке vmess нет адреса или id")
    ob = {"type": "vmess", "server": host, "server_port": _port(v.get("port")), "uuid": v["id"],
          "security": v.get("scy") or "auto", "alter_id": int(v.get("aid") or 0)}
    q = {"type": v.get("net"), "path": v.get("path"), "host": v.get("host"), "sni": v.get("sni"),
         "alpn": v.get("alpn"), "fp": v.get("fp"), "security": "tls" if v.get("tls") == "tls" else ""}
    q = {k: str(x) for k, x in q.items() if x}
    tls = _tls(q, host)
    if tls:
        ob["tls"] = tls
    tr = _transport(q)
    if tr:
        ob["transport"] = tr
    ob["tag"] = _tag(v.get("ps"), "vmess", host)
    return ob


# ------------------------------------------------------------------ маскирование секретов

def mask(obj):
    if isinstance(obj, dict):
        return {k: (MASK if k in SECRET_KEYS and isinstance(v, str) and v else mask(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask(x) for x in obj]
    return obj


def unmask(new, old):
    """Значения MASK в присланном объекте заменить настоящими из сохранённого (по тому же пути)."""
    if isinstance(new, dict):
        return {k: (old.get(k) if v == MASK and isinstance(old, dict) else unmask(v, old.get(k) if isinstance(old, dict) else None))
                for k, v in new.items()}
    if isinstance(new, list):
        return [unmask(x, old[i] if isinstance(old, list) and i < len(old) else None) for i, x in enumerate(new)]
    return new


def has_mask(obj):
    if isinstance(obj, dict):
        return any(has_mask(v) for v in obj.values())
    if isinstance(obj, list):
        return any(has_mask(x) for x in obj)
    return obj == MASK


# ------------------------------------------------------------------ проверка

def validate(vpn):
    """vpn.json -> (outbounds серверов, группа proxy, ошибки). Ничего не пишет."""
    errors = []
    if not isinstance(vpn, dict):
        return [], None, ["vpn.json: ожидается объект"]
    servers = vpn.get("servers")
    if not isinstance(servers, list) or not servers:
        return [], None, ["нет ни одного VPN-сервера"]
    if len(servers) > MAX_SERVERS:
        errors.append(f"слишком много серверов (больше {MAX_SERVERS})")
    out, tags = [], set()
    for i, s in enumerate(servers[:MAX_SERVERS], 1):
        ob = s.get("outbound") if isinstance(s, dict) else None
        where = f"сервер {i}"
        if not isinstance(ob, dict):
            errors.append(f"{where}: нет описания outbound")
            continue
        tag = str(ob.get("tag") or "")
        where = f"сервер {tag or i}"
        if not TAG_RE.match(tag) or tag.lower() in RESERVED:
            errors.append(f"{where}: имя должно быть 1–32 символа A-Z a-z 0-9 _ . - и не из {sorted(RESERVED)}")
        elif tag in tags:
            errors.append(f"{where}: имя повторяется")
        tags.add(tag)
        if ob.get("type") not in TYPES:
            errors.append(f"{where}: тип {ob.get('type')!r} не поддерживается ({', '.join(sorted(TYPES))})")
        if not isinstance(ob.get("server"), str) or not HOST_RE.match(ob["server"]):
            errors.append(f"{where}: неверный адрес сервера")
        if not isinstance(ob.get("server_port"), int) or not 0 < ob["server_port"] < 65536:
            errors.append(f"{where}: порт должен быть числом 1–65535")
        if has_mask(ob):
            errors.append(f"{where}: не задан секрет (uuid/пароль)")
        if len(json.dumps(ob)) > 8192:
            errors.append(f"{where}: описание слишком большое")
        if isinstance(s, dict) and s.get("enabled", True):
            out.append(ob)
    if not out and not errors:
        errors.append("все серверы выключены — включите хотя бы один")
    mode = vpn.get("mode", "urltest")
    if mode not in ("urltest", "select"):
        errors.append("режим должен быть urltest или select")
    names = [o.get("tag") for o in out]
    default = vpn.get("default")
    if mode == "select" and default not in names:
        default = names[0] if names else None
    group = {"type": "urltest", "tag": "proxy", "outbounds": names, "url": "https://www.gstatic.com/generate_204",
             "interval": "1m", "tolerance": 3000, "idle_timeout": "30m"} if mode == "urltest" else \
        {"type": "selector", "tag": "proxy", "outbounds": names, "default": default, "interrupt_exist_connections": True}
    return out, group, errors


def new_id():
    return secrets.token_hex(6)


def from_outbounds(outbounds):
    """Первичное заполнение vpn.json из outbounds base.json."""
    servers, mode, default, group = [], "urltest", None, None
    for o in outbounds:
        if o.get("tag") == "proxy" and o.get("type") in ("urltest", "selector"):
            group = o
        elif o.get("type") in TYPES:
            servers.append({"id": new_id(), "enabled": True, "outbound": copy.deepcopy(o)})
    if group:
        mode = "select" if group["type"] == "selector" else "urltest"
        default = group.get("default")
        members = group.get("outbounds") or []
        for s in servers:
            s["enabled"] = s["outbound"]["tag"] in members
        # порядок как в группе — чтобы собранный конфиг совпал с прежним один в один
        servers.sort(key=lambda s: members.index(s["outbound"]["tag"]) if s["outbound"]["tag"] in members else len(members))
    return {"version": 1, "mode": mode, "default": default, "servers": servers}


# ------------------------------------------------------------------ что изменилось (для журнала и бота; без секретов)

TYPE_NAMES = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks",
              "hysteria2": "Hysteria2", "tuic": "TUIC", "anytls": "AnyTLS"}
MODE_NAMES = {"urltest": "авто (самый быстрый)", "select": "вручную"}


def server_line(ob):
    return f"{ob.get('tag')} ({TYPE_NAMES.get(ob.get('type'), ob.get('type'))}, {ob.get('server')}:{ob.get('server_port')})"


def _secret_paths(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            if k in SECRET_KEYS:
                yield p, v
            else:
                yield from _secret_paths(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _secret_paths(v, f"{path}[{i}]")


def describe_changes(old, new):
    """Список изменений между двумя vpn.json — по-русски, секреты только как «изменён ключ»."""
    old, new = old or {}, new or {}
    out = []
    if old.get("mode", "urltest") != new.get("mode", "urltest"):
        out.append(f"режим: {MODE_NAMES.get(old.get('mode', 'urltest'))} → {MODE_NAMES.get(new.get('mode', 'urltest'))}")
    before = {s.get("id"): s for s in old.get("servers") or []}
    after = {s.get("id"): s for s in new.get("servers") or []}
    for sid, s in after.items():
        ob = s.get("outbound") or {}
        if sid not in before:
            out.append("добавлен сервер " + server_line(ob) + ("" if s.get("enabled", True) else " (выключен)"))
            continue
        was = before[sid]
        wob = was.get("outbound") or {}
        if was.get("enabled", True) != s.get("enabled", True):
            out.append(("включён" if s.get("enabled", True) else "выключен") + f" сервер {ob.get('tag')}")
        if wob.get("tag") != ob.get("tag"):
            out.append(f"переименован сервер {wob.get('tag')} → {ob.get('tag')}")
        if (wob.get("server"), wob.get("server_port")) != (ob.get("server"), ob.get("server_port")):
            out.append(f"сервер {ob.get('tag')}: адрес {wob.get('server')}:{wob.get('server_port')} → {ob.get('server')}:{ob.get('server_port')}")
        if wob.get("type") != ob.get("type"):
            out.append(f"сервер {ob.get('tag')}: протокол {wob.get('type')} → {ob.get('type')}")
        if dict(_secret_paths(wob)) != dict(_secret_paths(ob)):
            out.append(f"сервер {ob.get('tag')}: изменён ключ/пароль")
        rest = lambda o: {k: v for k, v in mask(o).items() if k not in ("tag", "server", "server_port", "type")}  # noqa: E731
        if rest(wob) != rest(ob):
            keys = sorted(k for k in set(rest(wob)) | set(rest(ob)) if rest(wob).get(k) != rest(ob).get(k))
            out.append(f"сервер {ob.get('tag')}: изменены настройки ({', '.join(keys)})")
    for sid, s in before.items():
        if sid not in after:
            out.append("удалён сервер " + server_line(s.get("outbound") or {}))
    if new.get("mode") == "select" and old.get("default") != new.get("default") and new.get("default"):
        out.append(f"сервер по умолчанию: {new.get('default')}")
    return out
