
from pathlib import Path
import ipaddress
import json
import re
import secrets
import subprocess
import sys

def load(path):
    with open(path) as stream:
        return json.load(stream)

stage, binary, port = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
base = load("/etc/sing-box/base.json")
current = load("/etc/sing-box/config.json")
custom = load("/etc/sing-box/custom.json")
try:
    inbounds = {item["tag"]: item for item in base["inbounds"]}
    address = ipaddress.IPv4Address(inbounds["dns-in"]["listen"])
    tun = inbounds["tun-in"]["interface_name"]
    dns_tags = {item["tag"] for item in base["dns"]["servers"]}
    outgoing = {item["tag"] for item in base["outbounds"]}
    local_sets = {item.get("tag"): item for item in base["route"]["rule_set"] if item.get("type") == "local"}
    external = current["experimental"]["clash_api"]
except (KeyError, TypeError, ValueError):
    sys.exit("Incompatible gateway configuration. See README.")
if (not {"dns-local", "dns-remote", "dns-fake"} <= dns_tags or
    not {"direct", "proxy"} <= outgoing or
    local_sets.get("custom", {}).get("path") != "/etc/sing-box/custom.json" or
    external.get("external_controller") != "127.0.0.1:9090" or
    not isinstance(external.get("secret"), str) or not external["secret"].strip() or
    inbounds["dns-in"].get("listen_port") != 53 or
    not isinstance(custom.get("rules"), list)):
    sys.exit("Incompatible DNS, rule sets, outbounds or loopback Clash API. See README.")

interfaces = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show"]))
matches = [(dev["ifname"], ipaddress.IPv4Interface(f'{item["local"]}/{item["prefixlen"]}').network)
           for dev in interfaces for item in dev.get("addr_info", []) if item.get("local") == str(address)]
if len(matches) != 1 or address.is_loopback or address.is_unspecified:
    sys.exit("dns-in must listen on one configured LAN IPv4 address.")
interface, lan = matches[0]
routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show", "default", "dev", interface]))
gateways = {route["gateway"] for route in routes if route.get("gateway")}
if len(gateways) != 1 or ipaddress.IPv4Address(next(iter(gateways))) not in lan:
    sys.exit("A unique default IPv4 gateway on the LAN is required.")
gateway = gateways.pop()
if not 1024 <= port <= 65535:
    sys.exit("WebUI port must be in 1024–65535.")
for value in (interface, tun):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", value) or value in {".", ".."}:
        sys.exit("Invalid interface name.")
if not re.fullmatch(r"/[a-zA-Z0-9_./-]+", binary):
    sys.exit("Invalid sing-box executable path.")

values = {"SBUI_LISTEN": address, "SBUI_LAN": lan, "SBUI_INTERFACE": interface, "SBUI_TUN": tun,
          "SBUI_GATEWAY": gateway, "SBUI_PORT": port, "SBUI_SING_BOX": binary}
(stage / "runtime.env").write_text("".join(f"{key}={value}\n" for key, value in values.items()))
(stage / "clash_secret").write_text(external["secret"] + "\n")
(stage / "web-password").write_text(secrets.token_urlsafe(27) + "\n")
