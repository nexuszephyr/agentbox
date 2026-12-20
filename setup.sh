#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
fi

# Verify Python 3.12+ is available on Ubuntu 24.04.
if ! command -v python3 >/dev/null 2>&1; then
    $SUDO apt-get update -qq
    $SUDO apt-get install -y -qq --no-install-recommends python3 python3-venv
fi

python3 -c 'import sys; assert sys.version_info >= (3, 12), f"Python 3.12+ required, got {sys.version}"'

# Ensure python3-venv/ensurepip is installed (avoids Ubuntu 24.04 PEP 668 / missing ensurepip errors).
if ! python3 -c 'import venv, ensurepip' >/dev/null 2>&1; then
    $SUDO apt-get update -qq
    $SUDO apt-get install -y -qq --no-install-recommends python3-venv
fi

# Create or refresh isolated local virtual environment.
if [ ! -x ".venv/bin/python" ]; then
    rm -rf .venv
    python3 -m venv .venv
fi

.venv/bin/pip install --quiet --upgrade pip setuptools wheel
.venv/bin/pip install --quiet --no-build-isolation -e ".[dev]"

chmod +x "$SCRIPT_DIR/agentbox"

# Pre-build the hardened sandbox image so runtime execution requires zero network access.
DOCKER_CMD=(docker)
if ! docker info >/dev/null 2>&1; then
    if [ -n "$SUDO" ]; then
        DOCKER_CMD=("$SUDO" docker)
    fi
fi

"${DOCKER_CMD[@]}" build -t agentbox-sandbox:latest -f docker/Dockerfile.sandbox docker/

# Verify offline runtime readiness before finishing setup.
.venv/bin/python -c 'import agentbox, yaml, pytest'
"${DOCKER_CMD[@]}" image inspect agentbox-sandbox:latest >/dev/null
"${DOCKER_CMD[@]}" run --rm --network=none agentbox-sandbox:latest python3 --version
"${DOCKER_CMD[@]}" run --rm --network=none agentbox-sandbox:latest grep --version | sed -n '1p'

echo "AgentBox setup complete (offline-ready)."
