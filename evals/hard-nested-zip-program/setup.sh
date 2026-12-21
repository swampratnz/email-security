#!/usr/bin/env bash
# Generate this case's sample email in the agent's working directory.
set -eu
python3 "$(dirname "$0")/../build_cases.py" --sample hard-nested-zip-program --out "$PWD"
