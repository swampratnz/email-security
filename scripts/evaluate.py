"""Measure phishcheck against labelled email corpora.

Corpora are not included in the repository (licensing, size, and some contain real
people's mail). Download them yourself, for example:

  Legitimate: SpamAssassin public corpus, https://spamassassin.apache.org/old/publiccorpus/
              (e.g. 20030228_easy_ham.tar.bz2, extract to a directory of files)
  Phishing:   Jose Nazario's phishing corpus, https://monkey.org/~jose/phishing/
              (mbox files such as phishing-2024)

Usage:
  python scripts/evaluate.py --legit path/to/easy_ham --phish path/to/phishing-2024 [--limit 2000]

Each argument may be a directory of message files or an mbox file, and may be repeated.
"""

from __future__ import annotations

import argparse
import mailbox
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugin" / "skills" / "phish-check" / "scripts"))

from phishcheck import analyze  # noqa: E402

LEVELS = ["no_red_flags_found", "suspicious", "high_risk"]


def messages(path: Path, limit: int):
    n = 0
    if path.is_dir():
        for p in sorted(path.iterdir()):
            if p.is_file() and not p.name.startswith("cmds"):
                yield p.read_bytes()
                n += 1
                if n >= limit:
                    return
    else:
        for msg in mailbox.mbox(str(path)):
            yield msg.as_bytes()
            n += 1
            if n >= limit:
                return


def run(paths: list[str], limit: int):
    levels: Counter[str] = Counter()
    finding_ids: Counter[str] = Counter()
    errors = 0
    total = 0
    for p in paths:
        for raw in messages(Path(p), limit):
            total += 1
            try:
                r = analyze(raw)
            except Exception as exc:  # noqa: BLE001 - we want to count, not stop
                errors += 1
                print(f"error: {exc!r}", file=sys.stderr)
                continue
            levels[r.level] += 1
            finding_ids.update({f.id for f in r.findings if f.severity.value >= 1})
    return total, levels, finding_ids, errors


def show(title: str, total: int, levels: Counter, finding_ids: Counter, errors: int) -> None:
    print(f"\n== {title}: {total} messages, {errors} errors")
    for lvl in LEVELS:
        print(f"  {lvl:20} {levels[lvl]:6}  {100 * levels[lvl] / max(total, 1):5.1f}%")
    print("  most common findings (share of messages):")
    for fid, n in finding_ids.most_common(12):
        print(f"    {fid:38} {100 * n / max(total, 1):5.1f}%")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--legit", action="append", default=[])
    ap.add_argument("--phish", action="append", default=[])
    ap.add_argument("--limit", type=int, default=10_000, help="Max messages per source")
    args = ap.parse_args()
    if args.legit:
        show("Legitimate (any flag = false positive)", *run(args.legit, args.limit))
    if args.phish:
        show("Phishing (no_red_flags_found = missed)", *run(args.phish, args.limit))


if __name__ == "__main__":
    main()
