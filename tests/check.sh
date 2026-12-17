#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n install.sh
bash -n update.sh
python_bin=$(command -v python3 || command -v python)
"$python_bin" -m py_compile prepare.py sbui/*.py
"$python_bin" -m json.tool sbui/catalog.json >/dev/null
node --check sbui/devices.js
node --check sbui/dashboard.js
PYTHONIOENCODING=utf-8 "$python_bin" - <<'PY' | node --check
from pathlib import Path
import re
html = Path("sbui/index.html").read_text(encoding="utf-8")
assert len(re.findall(r'\bid="([^"]+)"', html)) == len(set(re.findall(r'\bid="([^"]+)"', html)))
assert all(f'id="{key}"' in html for key in ["traffic-chart", "device-list", "device-editor", "vpncard", "custom"])
print(re.search(r"<script>(.*?)</script>", html, re.DOTALL).group(1))
PY
SBUI_LAN=127.0.0.0/8 "$python_bin" tests/wildcard.py
bash tests/update.sh
