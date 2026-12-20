#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD"
python3 -I dualpath.py --version
for f in tests/test_*.py; do python3 "$f"; done
bash -n install.sh
bash install.sh --check
python3 tools/build.py
(cd dist && sha256sum -c SHA256SUMS)
bash -n dist/install.sh
bash dist/install.sh --check
cat dist/install.sh | bash -s -- --check
