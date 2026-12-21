"""Summarise `claude plugin eval --json` results as a Markdown table.

    python scripts/eval_summary.py evals/results/summary-*/haiku.json [more.json ...]

For each model: the share of graders passed with and without the plugin, per case, plus
which graders failed. "Without" is Claude with no plugin, given the same request and
email: the difference is what the plugin adds.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def arm_score(runs: list[dict]) -> tuple[float, list[str]]:
    """Mean score over runs, and the graders that failed in any run."""
    if not runs:
        return float("nan"), []
    failed: set[str] = set()
    for r in runs:
        if r.get("error"):
            failed.add("ERROR")
        failed |= {g["name"] for g in r.get("graders", []) if g.get("scored", True) and not g.get("passed")}
    return sum(r.get("score", 0) for r in runs) / len(runs), sorted(failed)


def summarise(path: Path) -> str:
    data = json.loads(path.read_text())
    model = path.stem
    lines = [f"### {model}", "", "| Case | With plugin | Without | Failed with plugin | Failed without |",
             "|---|---|---|---|---|"]
    totals = {"with": [], "without": []}
    for case in data["cases"]:
        w, wf = arm_score(case["arms"].get("with", []))
        wo, wof = arm_score(case["arms"].get("without", []))
        totals["with"].append(w)
        totals["without"].append(wo)
        lines.append(f"| {case['name']} | {w:.0%} | {wo:.0%} | {', '.join(wf) or '-'} | {', '.join(wof) or '-'} |")
    mean = lambda xs: sum(xs) / len(xs) if xs else float("nan")  # noqa: E731
    runs = max((len(a) for c in data["cases"] for a in c["arms"].values()), default=0)
    lines += ["", f"**Mean score: {mean(totals['with']):.0%} with the plugin, {mean(totals['without']):.0%} without** "
              f"({len(data['cases'])} cases, {runs} run(s) each; cost ${data.get('costUsd', 0):.2f}"
              f"{', partial: cost ceiling hit' if data.get('partial') else ''}).", ""]
    return "\n".join(lines)


if __name__ == "__main__":
    print("\n".join(summarise(Path(p)) for p in sys.argv[1:]))
