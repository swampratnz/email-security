"""Build dist/phish-check.zip: the skill plus a bundled copy of the analyzer, for
uploading to claude.ai (Settings > Capabilities > Skills) or other skill hosts.

The Claude Code plugin doesn't need this: it runs the analyzer from src/ directly.

  python scripts/build_skill.py
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "phish-check"
PACKAGE = ROOT / "src" / "phishcheck"


def build(out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(SKILL.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and "vendor" not in path.relative_to(SKILL).parts:
                z.write(path, Path("phish-check") / path.relative_to(SKILL))
        for path in sorted(PACKAGE.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix in (".py", ".json"):
                z.write(path, Path("phish-check/scripts/vendor/phishcheck") / path.relative_to(PACKAGE))
        z.write(ROOT / "LICENSE", "phish-check/LICENSE")
    return out


if __name__ == "__main__":
    target = build(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "phish-check.zip")
    print(f"wrote {target}")
