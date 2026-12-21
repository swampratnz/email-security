#!/usr/bin/env bash
# Copy this case's sample email into the agent's working directory.
set -eu
for f in "$(dirname "$0")"/sample.*; do cp "$f" .; done
