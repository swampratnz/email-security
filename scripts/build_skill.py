"""Build dist/phish-check.zip: the skill folder (instructions, launcher and analyzer), for
uploading to claude.ai (Settings > Capabilities > Skills) or other skill hosts.

  python scripts/build_skill.py
"""

from __future__ import annotations

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "plugin" / "skills" / "phish-check"
KEEP = {".md", ".py", ".json"}


def build(out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(SKILL.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix in KEEP:
                z.write(path, Path("phish-check") / path.relative_to(SKILL))
        z.write(ROOT / "LICENSE", "phish-check/LICENSE")
    return out


if __name__ == "__main__":
    target = build(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "dist" / "phish-check.zip")
    print(f"wrote {target}")
