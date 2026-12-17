#!/usr/bin/env python3
"""Tiny LAN-only web UI for the sing-box gateway: which services go through the VPN
VPN servers and device routing.

Runs unprivileged as user `sbui`. It only writes /var/lib/sbui/selection.json and
/var/lib/sbui/vpn.json; sbui-apply.path picks the change up and applies it as root.
VPN secrets (uuid, passwords) never leave the box: the browser gets masks.
"""
import base64
import hmac
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python3 -I не кладёт каталог скрипта в sys.path
import devices
import vpnlib  # noqa: E402

LISTEN = (os.environ.get("SBUI_LISTEN", "127.0.0.1"), int(os.environ.get("SBUI_PORT", "8090")))
ALLOWED_HOSTS = {f"{LISTEN[0]}:{LISTEN[1]}"}
ALLOWED_HOSTS.update(os.environ.get("SBUI_ALLOWED_HOSTS", "").split())
PASSWORD_PATH = Path("/etc/sbui/web-password")
WEB_AUTH = base64.b64encode(b"admin:" + PASSWORD_PATH.read_bytes().strip()).decode() if __name__ == "__main__" else ""
TUN = os.environ.get("SBUI_TUN", "sbtun0")
CATALOG = "/opt/sbui/catalog.json"
INDEX = "/opt/sbui/index.html"
VAR = "/var/lib/sbui"
SELECTION = VAR + "/selection.json"
VPN = VAR + "/vpn.json"
STATUS = VAR + "/status.json"
SECRET = VAR + "/clash_secret"
AUDIT = VAR + "/audit.jsonl"   # кто и что менял — его читает бот уведомлений
CLASH = "http://127.0.0.1:9090"

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def clash(path, method="GET", body=None):
    try:
        with open(SECRET) as f:
            secret = f.read().strip()
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(CLASH + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=2) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except Exception:
        return None


def channels():
    group = clash("/proxies/proxy")
    if group is None:
        return {"running": False}
    result = {"running": True, "active": group.get("now"), "type": group.get("type"), "members": []}
    for name in group.get("all", []):
        info = clash("/proxies/" + urllib.parse.quote(name, safe="")) or {}
        hist = info.get("history") or []
        result["members"].append({"name": name, "delay": hist[-1].get("delay") if hist else None})
    return result


def audit(ip, kind, changes):
    """Строка в журнал действий. Секретов здесь нет: changes уже без значений ключей."""
    if not changes:
        return
    try:
        if os.path.exists(AUDIT) and os.path.getsize(AUDIT) > 256 * 1024:
            os.replace(AUDIT, AUDIT + ".1")
        with open(AUDIT, "a") as f:
            f.write(json.dumps({"ts": int(time.time()), "ip": ip, "kind": kind, "changes": changes}, ensure_ascii=False) + "\n")
    except OSError:
        pass


def selection_changes(old, new):
    out = []
    names = {s["id"]: s.get("name", s["id"]) for s in read_json(CATALOG, {"services": []})["services"]}
    was, now = set(old.get("services") or []), set(new.get("services") or [])
    if now - was:
        out.append("через VPN добавлены: " + ", ".join(sorted(names.get(i, i) for i in now - was)))
    if was - now:
        out.append("из VPN убраны: " + ", ".join(sorted(names.get(i, i) for i in was - now)))
    wd, nd = set(old.get("custom_domains") or []), set(new.get("custom_domains") or [])
    if nd - wd:
        out.append("добавлены домены: " + ", ".join(sorted(nd - wd)[:20]) + (" …" if len(nd - wd) > 20 else ""))
    if wd - nd:
        out.append("убраны домены: " + ", ".join(sorted(wd - nd)[:20]) + (" …" if len(wd - nd) > 20 else ""))
    return out


def vpn_for_browser():
    vpn = read_json(VPN, None)
    if vpn is None:
        return None
    return {"mode": vpn.get("mode", "urltest"), "default": vpn.get("default"),
            "servers": [{"id": s.get("id"), "enabled": s.get("enabled", True), "outbound": vpnlib.mask(s.get("outbound") or {})}
                        for s in vpn.get("servers") or []]}


class Handler(BaseHTTPRequestHandler):
    server_version = "sbui"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(data)

    def host_ok(self):
        return self.headers.get("Host", "") in ALLOWED_HOSTS

    def authorized(self):
        value = self.headers.get("Authorization", "")
        if value.isascii() and WEB_AUTH and hmac.compare_digest(value, "Basic " + WEB_AUTH):
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="VPN Router"')
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return False

    def do_GET(self):
        if not self.host_ok():
            return self.send(403, {"error": "bad host"})
        if self.path == "/healthz":
            return self.send(200, {"ok": True})
        if not self.authorized():
            return
        if self.path == "/api/traffic":
            stats = Path("/sys/class/net") / TUN / "statistics"
            try:
                received = int((stats / "rx_bytes").read_text())
                sent = int((stats / "tx_bytes").read_text())
            except (OSError, ValueError):
                return self.send(200, {"available": False})
            return self.send(200, {"available": True, "time": time.monotonic(),
                                   "received": received, "sent": sent})
        if self.path == "/":
            with open(INDEX, "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")
        if self.path in ("/devices.js", "/dashboard.js"):
            with open("/opt/sbui" + self.path, "rb") as f:
                return self.send(200, f.read(), "text/javascript; charset=utf-8")
        if self.path == "/api/devices":
            try:
                return self.send(200, devices.state())
            except (OSError, ValueError):
                return self.send(500, {"error": "Не удалось прочитать политики устройств"})
        if self.path == "/api/state":
            return self.send(200, {
                "catalog": read_json(CATALOG, {"groups": [], "services": []}),
                "selection": read_json(SELECTION, {"services": [], "custom_domains": []}),
                "vpn": vpn_for_browser(),
                "status": read_json(STATUS, None),
                "channels": channels(),
                "now": int(time.time()),
                "lan": str(devices.LAN),
            })
        self.send(404, {"error": "not found"})

    def read_body(self):
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {
            f"{scheme}://{host}" for host in ALLOWED_HOSTS for scheme in ("http", "https")
        }:
            self.send(403, {"error": "bad origin"})
            return None
        if self.headers.get("X-SBUI") != "1" or not self.headers.get("Content-Type", "").startswith("application/json"):
            self.send(403, {"error": "bad request"})
            return None
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self.send(400, {"error": "bad length"})
            return None
        if length <= 0 or length > 64 * 1024:
            self.send(413, {"error": "too large"})
            return None
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            self.send(400, {"error": "bad json"})
            return None
        if not isinstance(body, dict):
            self.send(400, {"error": "bad json"})
            return None
        return body

    def do_POST(self):
        if not self.host_ok():
            return self.send(403, {"error": "bad host"})
        if not self.authorized():
            return
        routes = {"/api/selection": self.post_selection, "/api/vpn": self.post_vpn,
                  "/api/vpn/parse": self.post_parse, "/api/vpn/active": self.post_active,
                  "/api/devices": self.post_devices, "/api/devices/rollback": self.post_devices}
        handler = routes.get(self.path)
        if handler is None:
            return self.send(404, {"error": "not found"})
        body = self.read_body()
        if body is not None:
            handler(body)

    def post_devices(self, body):
        try:
            revision = devices.update(body, rollback=self.path.endswith("/rollback"))
        except ValueError as exc:
            return self.send(400, {"error": str(exc)})
        except RuntimeError as exc:
            return self.send(409, {"error": str(exc)})
        except OSError:
            return self.send(500, {"error": "Не удалось сохранить политики устройств"})
        return self.send(200, {"ok": True, "revision": revision})

    def post_selection(self, body):
        ids = {s["id"] for s in read_json(CATALOG, {"services": []})["services"]}
        services = [s for s in body.get("services", []) if isinstance(s, str) and s in ids]
        domains, bad = [], []
        for d in body.get("custom_domains", []):
            d = str(d).strip().lower().lstrip(".")
            if not d:
                continue
            (domains if DOMAIN_RE.match(d) else bad).append(d)
        if bad:
            return self.send(400, {"error": "Неверные домены: " + ", ".join(bad[:10])})

        new = {"services": services, "custom_domains": domains[:500]}
        audit(self.client_address[0], "selection", selection_changes(read_json(SELECTION, {}), new))
        devices.save(SELECTION, new)
        self.send(200, {"ok": True, "requested_at": int(time.time())})

    def post_parse(self, body):
        try:
            ob = vpnlib.parse_link(str(body.get("link", ""))[:4096])
        except (vpnlib.LinkError, ValueError) as e:
            return self.send(400, {"error": "Ссылка не разобрана: %s" % e})
        self.send(200, {"outbound": ob})

    def post_vpn(self, body):
        old_vpn = read_json(VPN, {}) or {}
        old = {s.get("id"): s.get("outbound") or {} for s in old_vpn.get("servers") or []}
        servers = []
        for s in body.get("servers") or []:
            if not isinstance(s, dict) or not isinstance(s.get("outbound"), dict):
                return self.send(400, {"error": "Неверное описание сервера"})
            sid = s.get("id") if isinstance(s.get("id"), str) and re.fullmatch(r"[0-9a-f]{12}", s.get("id") or "") else vpnlib.new_id()
            ob = vpnlib.unmask(s["outbound"], old.get(sid))
            servers.append({"id": sid, "enabled": bool(s.get("enabled", True)), "outbound": ob})
        vpn = {"version": 1, "mode": body.get("mode", "urltest"), "default": body.get("default"), "servers": servers}
        _, _, errors = vpnlib.validate(vpn)
        if errors:
            return self.send(400, {"error": "; ".join(errors[:5])})
        audit(self.client_address[0], "vpn", vpnlib.describe_changes(old_vpn, vpn))
        devices.save(VPN, vpn, mode=0o600)
        self.send(200, {"ok": True, "requested_at": int(time.time())})

    def post_active(self, body):
        """Ручной режим: переключить сервер сразу, без перезапуска (selector через clash API)."""
        name = str(body.get("name", ""))
        group = clash("/proxies/proxy") or {}
        if group.get("type") != "Selector":
            return self.send(400, {"error": "Переключать вручную можно только в режиме «Вручную»"})
        if name not in (group.get("all") or []):
            return self.send(400, {"error": "Нет такого сервера"})
        # vpn.json не трогаем: его запись запустила бы перезапуск sing-box. Выбор переживает рестарт сам —
        # sing-box хранит его в cache.db (cache_file включён в base.json).
        if clash("/proxies/proxy", "PUT", {"name": name}) is None:
            return self.send(502, {"error": "sing-box не принял переключение"})
        audit(self.client_address[0], "active", [f"активный сервер вручную: {group.get('now')} → {name}"])
        self.send(200, {"ok": True})


if __name__ == "__main__":
    if not WEB_AUTH or not PASSWORD_PATH.read_bytes().strip():
        sys.exit("WebUI password is missing")
    os.umask(0o077)
    ThreadingHTTPServer(LISTEN, Handler).serve_forever()
