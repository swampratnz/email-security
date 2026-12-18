"""Command line: phishcheck message.eml [--json]"""

from __future__ import annotations

import argparse
import json
import sys

from . import Options, __version__, analyze

EXIT_CODES = {"no_red_flags_found": 0, "suspicious": 10, "high_risk": 20}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="phishcheck",
        description="Check an email message for signs of phishing. Works offline; never opens "
        "links or attachments.",
    )
    p.add_argument("files", nargs="+", help="Message files (.eml or Outlook .msg), pasted "
                   "headers or source, or - for stdin. Gmail: Download message. Outlook: save as .msg.")
    p.add_argument("--json", action="store_true", help="Output JSON (one object per file; a list if several).")
    p.add_argument("--excerpt", type=int, default=0, metavar="N",
                   help="Include the first N characters of the visible body, marked as untrusted.")
    p.add_argument("--trust-authserv", action="append", default=[], metavar="ID",
                   help="Only trust Authentication-Results from this server (e.g. mx.google.com). "
                   "Repeatable. Default: trust the topmost header.")
    p.add_argument("--exit-code", action="store_true",
                   help="Exit 10 if any message is suspicious, 20 if any is high risk.")
    p.add_argument("--version", action="version", version=f"phishcheck {__version__}")
    args = p.parse_args(argv)

    options = Options(trusted_authserv_ids=tuple(args.trust_authserv))
    reports = []
    for path in args.files:
        try:
            raw = sys.stdin.buffer.read() if path == "-" else open(path, "rb").read()
        except OSError as exc:
            print(f"phishcheck: cannot read {path}: {exc}", file=sys.stderr)
            return 2
        reports.append((path, analyze(raw, options, excerpt_chars=args.excerpt)))

    if args.json:
        data = [dict(r.to_dict(), file=path) for path, r in reports]
        json.dump(data[0] if len(data) == 1 else data, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
    else:
        for i, (path, r) in enumerate(reports):
            if len(reports) > 1:
                print(("\n" if i else "") + f"== {path} ==")
            print(r.to_text())

    if args.exit_code:
        return max(EXIT_CODES[r.level] for _, r in reports)
    return 0


def entry() -> int:
    try:
        return main()
    except BrokenPipeError:  # output piped into e.g. `head`
        sys.stderr.close()
        return 0


if __name__ == "__main__":
    raise SystemExit(entry())
