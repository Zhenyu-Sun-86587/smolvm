#!/usr/bin/env bash
# Record freshly built libraries. --skip-libkrunfw verifies the prior firmware.
set -euo pipefail
exec python3 "$(dirname "$0")/libkrun-provenance.py" stamp "$@"
