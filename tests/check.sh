#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n install.sh
bash -n update.sh
python_bin=$(command -v python3 || command -v python)
"$python_bin" -m py_compile prepare.py sbui/*.py
"$python_bin" -m json.tool sbui/catalog.json >/dev/null
node --check sbui/dashboard.js
PYTHONIOENCODING=utf-8 "$python_bin" - <<'PY' | node --check
from pathlib import Path
import re
html = Path("sbui/index.html").read_text(encoding="utf-8")
assert len(re.findall(r'\bid="([^"]+)"', html)) == len(set(re.findall(r'\bid="([^"]+)"', html)))
assert all(f'id="{key}"' in html for key in ["traffic-chart", "vpncard", "custom"])
assert "device-panel" not in html and "/devices.js" not in html
print(re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1))
PY
"$python_bin" - <<'PY'
from io import BytesIO
import sys
from unittest.mock import Mock

sys.path.insert(0, "sbui")
from app import Handler

handler = Mock(wfile=BytesIO())
Handler.send(handler, 200, b"")
headers = dict(call.args for call in handler.send_header.call_args_list)
policy = dict((parts[0], parts[1:]) for rule in headers["Content-Security-Policy"].split(";")
              if (parts := rule.split()))
assert "'self'" in policy["script-src"], "The traffic script is served from this origin"
for method in (Handler.do_GET, Handler.do_POST):
    endpoint = Mock(path="/api/devices")
    method(endpoint)
    assert endpoint.send.call_args.args[0] == 404
    endpoint.read_body.assert_not_called()
PY
bash tests/update.sh
