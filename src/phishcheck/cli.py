"""Command line.

  phishcheck message.eml [--json]                    a file: .eml, .msg, pasted source or headers
  phishcheck --connector-json msg.json [--headers h.txt] [--attachment file ...]
  phishcheck --triage messages.json                  quick check of many messages (metadata only)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import Options, __version__, analyze
from .connectors import compose, triage_items, triage_message

EXIT_CODES = {"no_red_flags_found": 0, "suspicious": 10, "high_risk": 20}


def _read(path: str) -> bytes:
    return sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()


def _load_json(path: str):
    return json.loads(_read(path).decode("utf-8", "replace"))


def _triage(args, options) -> tuple[list[dict], int]:
    items = triage_items(_load_json(args.triage))
    rows = []
    for item in items:
        r = analyze(triage_message(item), options, source="triage")
        flags = [f for f in r.findings if f.severity.value >= 1]
        rows.append({
            "id": item["id"],
            "from": item["from"],
            "from_name": item["from_name"],
            "subject": item["subject"],
            "date": item["date"],
            "level": r.level,
            "reasons": [f.title for f in flags[:3]],
            "finding_ids": [f.id for f in flags],
        })
    worst = max((EXIT_CODES[r["level"]] for r in rows), default=0)
    return rows, worst


def _print_triage(rows: list[dict]) -> None:
    order = {"high_risk": 0, "suspicious": 1, "no_red_flags_found": 2}
    print(f"Quick check of {len(rows)} messages (sender, subject and preview only):\n")
    for r in sorted(rows, key=lambda r: order[r["level"]]):
        label = {"high_risk": "HIGH RISK", "suspicious": "SUSPICIOUS", "no_red_flags_found": "no flags"}[r["level"]]
        who = f"{r['from_name']} <{r['from']}>" if r["from_name"] else r["from"]
        print(f"[{label:10}] {who} | {r['subject'][:70]} | id={r['id']}")
        for reason in r["reasons"]:
            print(f"               - {reason}")
    print("\nMessages without flags were not fully checked. Run a full check on anything that "
          "asks you to log in, pay, or open an attachment.")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="phishcheck",
        description="Check email for signs of phishing. Works offline; never opens links or "
        "attachments.",
    )
    p.add_argument("files", nargs="*", help="Message files (.eml or Outlook .msg), pasted "
                   "headers or source, or - for stdin. Gmail: Download message. Outlook: save as .msg.")
    p.add_argument("--connector-json", metavar="FILE",
                   help="A message as returned by Claude's Gmail or Microsoft 365 connector (JSON).")
    p.add_argument("--headers", metavar="FILE",
                   help="With --connector-json: the message's internet headers, pasted by the user.")
    p.add_argument("--attachment", action="append", default=[], metavar="FILE",
                   help="With --connector-json: a downloaded attachment to inspect. Repeatable.")
    p.add_argument("--triage", metavar="FILE",
                   help="Quick check of many messages from a JSON list of connector search results.")
    p.add_argument("--json", action="store_true", help="Output JSON.")
    p.add_argument("--excerpt", type=int, default=0, metavar="N",
                   help="Include the first N characters of the visible body, marked as untrusted.")
    p.add_argument("--trust-authserv", action="append", default=[], metavar="ID",
                   help="Only trust Authentication-Results from this server (e.g. mx.google.com). "
                   "Repeatable. Default: trust the topmost header.")
    p.add_argument("--exit-code", action="store_true",
                   help="Exit 10 if any message is suspicious, 20 if any is high risk.")
    p.add_argument("--version", action="version", version=f"phishcheck {__version__}")
    args = p.parse_args(argv)

    modes = sum(bool(x) for x in (args.files, args.connector_json, args.triage))
    if modes != 1:
        p.error("give message files, or --connector-json, or --triage (exactly one)")
    if (args.headers or args.attachment) and not args.connector_json:
        p.error("--headers and --attachment go with --connector-json")

    options = Options(trusted_authserv_ids=tuple(args.trust_authserv))
    try:
        if args.triage:
            rows, worst = _triage(args, options)
            if args.json:
                json.dump(rows, sys.stdout, indent=2, ensure_ascii=False)
                sys.stdout.write("\n")
            else:
                _print_triage(rows)
            return worst if args.exit_code else 0

        reports = []
        if args.connector_json:
            message = _load_json(args.connector_json)
            headers = _read(args.headers).decode("utf-8", "replace") if args.headers else None
            raw = compose(message, headers, [Path(a) for a in args.attachment])
            source = "connector_with_headers" if headers else "connector"
            reports.append((args.connector_json, analyze(raw, options, excerpt_chars=args.excerpt, source=source)))
        else:
            for path in args.files:
                reports.append((path, analyze(_read(path), options, excerpt_chars=args.excerpt)))
    except OSError as exc:
        print(f"phishcheck: {exc}", file=sys.stderr)
        return 2
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        print(f"phishcheck: not valid JSON: {exc}", file=sys.stderr)
        return 2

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
