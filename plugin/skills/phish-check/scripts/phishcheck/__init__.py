"""phishcheck: offline phishing analysis for email messages.

Usage::

    from phishcheck import analyze
    report = analyze(open("message.eml", "rb").read())
    print(report.level, report.to_dict())
"""

from __future__ import annotations

__version__ = "0.2.0"

__all__ = ["analyze", "Options", "__version__"]

from .analyzers import Context, Options, all_analyzers  # noqa: E402
from .models import Finding, Severity  # noqa: E402
from .parse import parse_message  # noqa: E402


def analyze(raw: bytes | str, options: Options | None = None, excerpt_chars: int = 0, source: str | None = None,
            notes: list[str] | None = None):
    """Analyse a raw RFC 5322 message (or .msg file) and return a Report.

    ``source`` describes where the message came from when the caller built it (for
    example from connector JSON); it only changes the report's limitations.
    """
    from .report import Report

    ctx = Context(options=options or Options())
    findings = []
    try:
        email = parse_message(raw, source=source)
        email.notes.extend(notes or [])
    except Exception as exc:  # noqa: BLE001 - fail closed, as below
        email = parse_message(b"", source=source)
        findings.append(Finding(
            "internal.unreadable", "internal", Severity.HIGH,
            "The message could not be read",
            "The message is malformed in a way the analyzer could not handle, so nothing in "
            "it was checked. Treat it with caution, and please report the problem.",
            {"error": type(exc).__name__},
        ))
    for analyzer in all_analyzers():
        try:
            findings.extend(analyzer(email, ctx))
        except Exception as exc:  # noqa: BLE001
            # Fail closed: a check that crashes must not let the message through as
            # "no red flags found", or crashing it would be a way to evade detection.
            findings.append(Finding(
                "internal.check_failed", "internal", Severity.HIGH,
                "Some checks could not be completed on this message",
                "Part of the analysis failed on this message's content, so the result is "
                "incomplete. Treat the email with caution, and please report the problem.",
                {"check": getattr(analyzer, "__module__", "?").rsplit(".", 1)[-1], "error": type(exc).__name__},
            ))
    return Report(email=email, findings=findings, ctx=ctx, excerpt_chars=excerpt_chars)
