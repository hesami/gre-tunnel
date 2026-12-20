#!/usr/bin/env bash
# Local checkout entry point. The Release builder embeds dualpath.py here.
set -euo pipefail
bootstrap_dualpath() (
    set -euo pipefail
    umask 077
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    if [[ ${1:-} != --check && $EUID -ne 0 ]]; then
        echo 'Run this installer with sudo bash.' >&2
        exit 1
    fi
    dir=$(mktemp -d)
    trap 'rm -rf -- "$dir"' EXIT
    # EMBED_START
    cp -- "$(dirname -- "${BASH_SOURCE[0]}")/dualpath.py" "$dir/dualpath.py"
    # EMBED_END
    if [[ ${1:-} == --check ]]; then
        python3 -I "$dir/dualpath.py" --version
        exit
    fi
    if ! command -v python3 >/dev/null; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove python3 ca-certificates
    fi
    python3 -I "$dir/dualpath.py" setup </dev/tty
)
bootstrap_dualpath "$@"
