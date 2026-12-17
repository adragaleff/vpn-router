
import copy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sbui"))
import devices

original = {
    "dns": {"final": "dns-local", "rules": [{"rule_set": ["global"], "server": "dns-fake"}]},
    "route": {"rules": [{"rule_set": ["global"], "outbound": "proxy"}]},
}
wildcard = {"domain": "*", "action": "PROXY", "suffix": True}
exception = {"domain": "example.org", "action": "DIRECT", "suffix": True}
client = {"ip": "192.0.2.10", "mode": "CUSTOM", "inherit": True, "rules": [wildcard, exception]}

candidate = copy.deepcopy(original)
devices.rule_sets(candidate, {"devices": [client]})
dns = candidate["dns"]["rules"]
route = candidate["route"]["rules"]
assert dns[0]["domain_suffix"] == ["example.org"] and dns[0]["server"] == "dns-local"
assert route[0]["domain_suffix"] == ["example.org"] and route[0]["outbound"] == "direct"
for rule in dns[1:4] + route[1:3]:
    assert rule["type"] == "logical"
    assert rule["rules"][0]["source_ip_cidr"] == ["192.0.2.10/32"]
    assert rule["rules"][2]["invert"] and "local" in rule["rules"][2]["domain_suffix"]
assert dns[2]["server"] == "dns-fake"
assert route[2]["outbound"] == "proxy"
assert dns[-1] == original["dns"]["rules"][0]
assert route[-1] == original["route"]["rules"][0]

global_only = copy.deepcopy(original)
devices.rule_sets(global_only, {"devices": [{**client, "mode": "GLOBAL"}]})
assert global_only == original

# Validate the stored format using an address from the test listener's subnet.
entry = {**client, "ip": "127.0.0.10"}
assert devices.validate({"devices": [entry]})["devices"][0]["rules"] == [wildcard, exception]
try:
    devices.validate({"devices": [{**entry, "rules": [{**wildcard, "action": "DIRECT"}]}]})
except ValueError:
    pass
else:
    raise AssertionError("DIRECT * must be rejected")
