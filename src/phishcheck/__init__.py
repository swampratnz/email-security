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
from .parse import parse_message  # noqa: E402


def analyze(raw: bytes | str, options: Options | None = None, excerpt_chars: int = 0, source: str | None = None):
    """Analyse a raw RFC 5322 message (or .msg file) and return a Report.

    ``source`` describes where the message came from when the caller built it (for
    example from connector JSON); it only changes the report's limitations.
    """
    from .report import Report

    email = parse_message(raw, source=source)
    ctx = Context(options=options or Options())
    findings = []
    for analyzer in all_analyzers():
        findings.extend(analyzer(email, ctx))
    return Report(email=email, findings=findings, ctx=ctx, excerpt_chars=excerpt_chars)
