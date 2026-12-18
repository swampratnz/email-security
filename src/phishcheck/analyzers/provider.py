"""Verdicts the mail provider's own filter recorded in the headers (Microsoft 365).

Microsoft stamps every inbound message with ``X-Forefront-Antispam-Report`` (spam
confidence level, category, filtering verdict). For mail that reached the inbox these
usually say "clean", and that is **never** treated as evidence of safety: the filter
missed whatever reached the inbox, and a sender can add fake clean-looking headers.
Verdicts can only raise the risk, never lower it, and only the topmost header (stamped
on arrival) is read.

The most useful case for inbox mail is an *override*: Microsoft flagged the message but
an allow rule or safe-senders list delivered it anyway.
"""

from __future__ import annotations

from ..models import Finding, Severity
from ..parse import ParsedEmail
from . import Context

CAT = "provider"

# CAT values: Microsoft's protection-policy category for the message.
_CATEGORIES = {
    "HPHSH": (Severity.CRITICAL, "high-confidence phishing"),
    "PHSH": (Severity.HIGH, "phishing"),
    "MALW": (Severity.CRITICAL, "malware"),
    "AMP": (Severity.CRITICAL, "malware"),
    "SPOOF": (Severity.HIGH, "spoofing (the sender is pretending to be someone else)"),
    "UIMP": (Severity.HIGH, "impersonation of a person"),
    "DIMP": (Severity.HIGH, "impersonation of a domain"),
    "GIMP": (Severity.HIGH, "impersonation (based on your mailbox's usual contacts)"),
    "HSPM": (Severity.MEDIUM, "high-confidence spam"),
    "SPM": (Severity.MEDIUM, "spam"),
}

# SFV values meaning filtering was skipped or overridden and the message was delivered.
_OVERRIDES = {
    "SKA": "the sender is on an allow list in the organisation's anti-spam policy",
    "SKN": "an organisation mail-flow rule marked it as not spam",
    "SFE": "the sender is on your Safe Senders list",
    "SKQ": "it was released from quarantine",
    "SKI": "it was sent within your own organisation",
}


def _parse_report(value: str) -> dict[str, str]:
    fields = {}
    for part in value.split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            fields.setdefault(k.strip().upper(), v.strip())
    return fields


_FIRST_CONTACT = ("aka.ms/learnaboutsenderidentification", "you don't often get email from", "you don’t often get email from")


def _first_contact(email: ParsedEmail) -> list[Finding]:
    """Microsoft's first-contact safety tip, which Outlook writes into the stored body."""
    hrefs = " ".join(link.href.lower() for link in email.html.links)
    text = email.visible_text.lower()
    if any(marker in hrefs or marker in text for marker in _FIRST_CONTACT):
        return [
            Finding(
                "provider.microsoft_first_contact", CAT, Severity.INFO,
                "Microsoft notes you don't often get email from this sender",
                "Outlook added its first-contact safety tip. On its own this means nothing, but a "
                "first-time sender claiming to be someone you deal with regularly is a warning sign.",
            )
        ]
    return []


def analyze(email: ParsedEmail, ctx: Context) -> list[Finding]:
    first_contact = _first_contact(email)
    if first_contact:
        ctx.facts["first_contact"] = True
    reports = email.header_values("X-Forefront-Antispam-Report")
    if not reports:
        return first_contact
    fields = _parse_report(reports[0])
    cat = fields.get("CAT", "").upper()
    sfv = fields.get("SFV", "").upper()
    try:
        scl = int(fields.get("SCL", ""))
    except ValueError:
        scl = None

    ctx.facts["provider"] = {"name": "Microsoft 365", "category": cat or None, "filter_verdict": sfv or None, "scl": scl}
    evidence = {"category": cat, "filter_verdict": sfv, "scl": scl}
    findings: list[Finding] = list(first_contact)

    flagged = cat in _CATEGORIES or (scl is not None and scl >= 5)
    if cat in _CATEGORIES:
        sev, label = _CATEGORIES[cat]
        findings.append(
            Finding(
                f"provider.microsoft_{cat.lower()}", CAT, sev,
                f"Microsoft's filter classified this message as {label}",
                f"Microsoft 365 recorded the category '{cat}' when the message arrived.",
                evidence,
            )
        )
    elif scl is not None and scl >= 5:
        findings.append(
            Finding(
                "provider.microsoft_spam_score", CAT, Severity.MEDIUM,
                f"Microsoft rated this message as spam (spam confidence level {scl} of 9)",
                "Microsoft 365's filter considered this message spam when it arrived.",
                evidence,
            )
        )

    if sfv in _OVERRIDES:
        if flagged:
            findings.append(
                Finding(
                    "provider.filter_overridden", CAT, Severity.HIGH,
                    "Microsoft flagged this message, but a rule let it into your inbox anyway",
                    f"The filter's verdict was overridden because {_OVERRIDES[sfv]}. Allow rules "
                    "are a common reason phishing reaches the inbox: check whether this sender "
                    "should really be trusted.",
                    evidence,
                )
            )
        elif sfv != "SKI":
            findings.append(
                Finding(
                    "provider.filter_skipped", CAT, Severity.INFO,
                    "Microsoft's spam filter was skipped for this message",
                    f"Filtering was bypassed because {_OVERRIDES[sfv]}, so Microsoft's filter "
                    "did not assess it.",
                    evidence,
                )
            )
    return findings
