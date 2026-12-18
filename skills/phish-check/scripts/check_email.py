#!/usr/bin/env python3
"""Run the phishcheck analyzer from this skill.

Finds the package either bundled next to this script (skill uploaded to claude.ai, built
by scripts/build_skill.py) or in the plugin's src/ folder (Claude Code plugin install).
Standard library only; never opens links or attachments.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for candidate in (HERE / "vendor", HERE.parent.parent.parent / "src"):
    if (candidate / "phishcheck" / "__init__.py").is_file():
        sys.path.insert(0, str(candidate))
        break
else:
    sys.exit("phishcheck: analyzer package not found (expected scripts/vendor/ or the plugin's src/)")

from phishcheck.cli import entry  # noqa: E402

raise SystemExit(entry())
