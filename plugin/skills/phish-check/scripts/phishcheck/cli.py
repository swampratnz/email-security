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
from .report import safe_text

EXIT_CODES = {"no_red_flags_found": 0, "suspicious": 10, "high_risk": 20}
MAX_INPUT_BYTES = 50 * 1024 * 1024  # far above any real email; bounds memory and time


def _read(path: str) -> bytes:
    if path == "-":
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    else:
        with open(path, "rb") as f:
            data = f.read(MAX_INPUT_BYTES + 1)
    if len(data) > MAX_INPUT_BYTES:
        raise OSError(f"{path}: input too large (over {MAX_INPUT_BYTES // (1024 * 1024)} MB)")
    return data


def _input_list(path: str) -> list[str]:
    """A JSON list of message file paths. Lets Claude pass a path whose name came from the
    email (Gmail names downloads after the subject) without putting it on a command line."""
    items = _load_json(path)
    if isinstance(items, dict):
        items = items.get("files", [])
    return [str(x) for x in items if isinstance(x, str) and x] if isinstance(items, list) else []


def _attachment_list(path: str) -> list[tuple[Path, str]]:
    """A JSON list of {"path": ..., "name": ...}: lets attachment names chosen by the
    sender reach the analyzer without ever appearing on a command line."""
    items = _load_json(path)
    out = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and item.get("path"):
            p = Path(str(item["path"]))
            out.append((p, str(item.get("name") or p.name)))
    return out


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


def _triage_text(rows: list[dict]) -> str:
    order = {"high_risk": 0, "suspicious": 1, "no_red_flags_found": 2}
    labels = {"high_risk": "HIGH RISK", "suspicious": "SUSPICIOUS", "no_red_flags_found": "no flags"}
    lines = [f"Quick check of {len(rows)} messages (sender, subject and preview only):", ""]
    for r in sorted(rows, key=lambda r: order[r["level"]]):
        who = f"{r['from_name']} <{r['from']}>" if r["from_name"] else r["from"]
        lines.append(f"[{labels[r['level']]:10}] {who} | {r['subject'][:70]} | id={r['id']}")
        lines += [f"               - {reason}" for reason in r["reasons"]]
    lines += ["", "Messages without flags were not fully checked. Run a full check on anything "
              "that asks you to log in, pay, or open an attachment."]
    return safe_text("\n".join(lines))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="phishcheck",
        description="Check email for signs of phishing. Works offline; never opens links or "
        "attachments.",
    )
    p.add_argument("files", nargs="*", help="Message files (.eml or Outlook .msg), pasted "
                   "headers or source, or - for stdin. Gmail: Download message. Outlook: save as .msg.")
    p.add_argument("--input-list", metavar="FILE",
                   help="JSON list of message file paths. Use instead of naming files when a "
                   "path may contain characters from the email.")
    p.add_argument("--connector-json", metavar="FILE",
                   help="A message as returned by Claude's Gmail or Microsoft 365 connector (JSON).")
    p.add_argument("--headers", metavar="FILE",
                   help="With --connector-json: the message's internet headers, pasted by the user.")
    p.add_argument("--attachment", action="append", default=[], metavar="FILE",
                   help="With --connector-json: a downloaded attachment to inspect. Repeatable.")
    p.add_argument("--attachment-list", metavar="FILE",
                   help='With --connector-json: JSON list of {"path": ..., "name": ...} for downloaded '
                   "attachments. Use this instead of --attachment when names come from the email.")
    p.add_argument("--triage", metavar="FILE",
                   help="Quick check of many messages from a JSON list of connector search results.")
    p.add_argument("--sender-history", type=int, metavar="N",
                   help="How many earlier messages the user has from the sender's domain (0 = "
                   "first contact), looked up in their mailbox. Optional.")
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

    if args.input_list:
        try:
            args.files = list(args.files) + _input_list(args.input_list)
        except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
            print(f"phishcheck: {exc}", file=sys.stderr)
            return 2
    modes = sum(bool(x) for x in (args.files, args.connector_json, args.triage))
    if modes != 1:
        p.error("give message files (or --input-list), or --connector-json, or --triage (exactly one)")
    if (args.headers or args.attachment or args.attachment_list) and not args.connector_json:
        p.error("--headers, --attachment and --attachment-list go with --connector-json")

    if args.sender_history is not None and args.sender_history < 0:
        p.error("--sender-history must be 0 or more")
    options = Options(trusted_authserv_ids=tuple(args.trust_authserv), sender_history=args.sender_history)
    try:
        if args.triage:
            rows, worst = _triage(args, options)
            if args.json:
                json.dump(rows, sys.stdout, indent=2)
                sys.stdout.write("\n")
            else:
                print(_triage_text(rows))
            return worst if args.exit_code else 0

        reports = []
        if args.connector_json:
            message = _load_json(args.connector_json)
            headers = _read(args.headers).decode("utf-8", "replace") if args.headers else None
            files: list = [Path(a) for a in args.attachment]
            if args.attachment_list:
                files += _attachment_list(args.attachment_list)
            notes: list[str] = []
            raw = compose(message, headers, files, notes=notes)
            source = "connector_with_headers" if headers else "connector"
            reports.append((args.connector_json, analyze(raw, options, excerpt_chars=args.excerpt, source=source, notes=notes)))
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
        json.dump(data[0] if len(data) == 1 else data, sys.stdout, indent=2)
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
