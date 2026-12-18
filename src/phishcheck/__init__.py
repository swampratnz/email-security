"""phishcheck: offline phishing analysis for email messages.

Usage::

    from phishcheck import analyze
    report = analyze(open("message.eml", "rb").read())
    print(report.level, report.to_dict())
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["analyze", "Options", "__version__"]

from .analyzers import Context, Options, all_analyzers  # noqa: E402
from .parse import parse_message  # noqa: E402


def analyze(raw: bytes | str, options: Options | None = None, excerpt_chars: int = 0):
    """Analyse a raw RFC 5322 message (an .eml file's contents) and return a Report."""
    from .report import Report

    email = parse_message(raw)
    ctx = Context(options=options or Options())
    findings = []
    for analyzer in all_analyzers():
        findings.extend(analyzer(email, ctx))
    return Report(email=email, findings=findings, ctx=ctx, excerpt_chars=excerpt_chars)
