#!/usr/bin/env bash
# Check all published targets, or one target selected by a distribution builder.
set -euo pipefail
exec python3 "$(dirname "$0")/libkrun-provenance.py" check "$@"
