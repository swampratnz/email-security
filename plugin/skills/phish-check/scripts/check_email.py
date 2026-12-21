#!/usr/bin/env python3
"""Run the phishcheck analyzer from this skill.

The analyzer package sits next to this script (scripts/phishcheck/), in the Claude Code
plugin and in the claude.ai skill zip alike. Standard library only; never opens links
or attachments.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if not (HERE / "phishcheck" / "__init__.py").is_file():
    sys.exit("phishcheck: analyzer package not found next to this script (scripts/phishcheck/)")
# Explicit, because `python -I` leaves the script's folder off sys.path.
sys.path.insert(0, str(HERE))

from phishcheck.cli import entry  # noqa: E402

raise SystemExit(entry())
