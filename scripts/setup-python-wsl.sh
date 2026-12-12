#!/usr/bin/env bash
set -euo pipefail
export UV_CACHE_DIR=/var/lib/vulnfixloop/uv-cache
export UV_PYTHON_INSTALL_DIR=/var/lib/vulnfixloop/python
uv=/root/.local/bin/uv
mountpoint -q /var/lib/vulnfixloop
"$uv" python install 3.13
"$uv" venv --python 3.13 /var/lib/vulnfixloop/venv
"$uv" pip install --python /var/lib/vulnfixloop/venv/bin/python -r /mnt/d/SE/VulnFixLoop/requirements.txt
/var/lib/vulnfixloop/venv/bin/python --version
