from __future__ import annotations

from email.message import EmailMessage
from pathlib import Path

import pytest

from phishcheck import analyze

FIXTURES = Path(__file__).parent / "fixtures"

GOOD_AUTH = (
    "mx.google.com; dkim=pass header.i=@{d}; spf=pass smtp.mailfrom=bounce@{d}; "
    "dmarc=pass (p=REJECT) header.from={d}"
)


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def make_message(
    *,
    from_: str = "Alex <alex@example.com>",
    subject: str = "Hello",
    text: str | None = "Hi there.",
    html: str | None = None,
    reply_to: str | None = None,
    auth: str | None = None,
    attachments: list[tuple[str, bytes, str]] = (),
    headers: dict[str, str] | None = None,
) -> bytes:
    """Build a raw message. ``auth`` may contain '{d}' for the From domain."""
    msg = EmailMessage()
    if auth is not None:
        domain = from_.rsplit("@", 1)[-1].rstrip(">")
        results = auth.format(d=domain)
        first = results.split(";", 1)[0].strip()
        # The receiving server records itself in a Received header above its results.
        by = "AM0PR01MB1234.eurprd01.prod.outlook.com" if "=" in first else first
        msg["Received"] = f"from mail.sender.example ([192.0.2.1]) by {by} with ESMTPS; Thu, 17 Dec 2026 01:00:00 +0000"
        msg["Authentication-Results"] = results
    msg["From"] = from_
    msg["To"] = "reader@recipient.example"
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    for k, v in (headers or {}).items():
        msg[k] = v
    if text is not None:
        msg.set_content(text)
    if html is not None:
        if text is None:
            msg.set_content(html, subtype="html")
        else:
            msg.add_alternative(html, subtype="html")
    for filename, data, ctype in attachments:
        maintype, subtype = ctype.split("/", 1)
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return msg.as_bytes()


def ids(report) -> set[str]:
    return {f.id for f in report.findings}


@pytest.fixture
def run():
    def _run(raw, **kw):
        return analyze(raw, **kw)

    return _run
