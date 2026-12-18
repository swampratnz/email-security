"""Build analyzable messages from what Claude's mail connectors return.

Claude's Gmail and Microsoft 365 connectors return a message as JSON (sender, recipients,
subject, HTML body, attachment names) but not its internet headers. This module turns
that JSON back into an RFC 5322 message so the normal analyzers can run, optionally
combined with:

- headers the user pasted (Outlook "View message details", Gmail "Show original"), which
  restore the sender-authentication checks; and
- attachment files the connector downloaded, so their contents can be inspected.

Attachments known only by name are included as placeholders: name and type checks run,
content checks don't, and the report says so.

The shapes are handled tolerantly: field names differ between connectors and versions.
"""

from __future__ import annotations

import base64
import binascii
import mimetypes
import re
from email import policy
from email.message import EmailMessage
from email.utils import formataddr
from pathlib import Path
from typing import Any

PLACEHOLDER_HEADER = "X-Phishcheck-Placeholder"

_CONTENT_HEADERS = re.compile(
    r"^(content-type|content-transfer-encoding|mime-version|content-disposition)\s*:", re.I
)


def strip_content_headers(headers: str) -> str:
    """Remove MIME structure headers (and their folded lines) from a header block."""
    out, skipping = [], False
    for line in headers.replace("\r\n", "\n").split("\n"):
        if not line.strip():
            if out:
                break  # end of the header block: ignore anything pasted after it
            continue
        if line[:1] in (" ", "\t"):
            if not skipping:
                out.append(line)
            continue
        skipping = bool(_CONTENT_HEADERS.match(line))
        if not skipping:
            out.append(line)
    return "\n".join(out)


def _first(d: dict, *keys: str) -> Any:
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""):
            return d[k]
    return None


def _address(value: Any, display_names: dict | None = None) -> tuple[str, str]:
    """Return (display name, address) from a string, dict or Graph emailAddress shape."""
    if isinstance(value, dict):
        inner = value.get("emailAddress", value)
        addr = _first(inner, "address", "email", "emailAddress") or ""
        name = _first(inner, "name", "displayName") or ""
        return str(name), str(addr)
    if isinstance(value, str):
        m = re.match(r"^\s*(.*?)\s*<([^<>]+@[^<>]+)>\s*$", value)
        if m:
            return m.group(1).strip().strip('"'), m.group(2).strip()
        name = (display_names or {}).get(value, "") if isinstance(display_names, dict) else ""
        return str(name), value.strip()
    return "", ""


def _addresses(value: Any, display_names: dict | None = None) -> list[tuple[str, str]]:
    if value in (None, ""):
        return []
    items = value if isinstance(value, list) else [value]
    return [a for a in (_address(v, display_names) for v in items) if a[1] or a[0]]


def _fmt(pairs: list[tuple[str, str]]) -> str:
    return ", ".join(formataddr(p) if p[1] else p[0] for p in pairs)


def _raw_message(message: dict) -> bytes | None:
    """Gmail's RAW format: the full original message, headers included."""
    raw = _first(message, "raw", "rawContent", "mime")
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    try:
        decoded = base64.urlsafe_b64decode(candidate + "=" * (-len(candidate) % 4))
        if re.match(rb"^[!-9;-~]+:", decoded):
            return decoded
    except (binascii.Error, ValueError):
        pass
    if re.match(r"^[!-9;-~]+:", candidate):
        return raw.lstrip().encode("utf-8", "surrogateescape")
    return None


def _bodies(message: dict) -> tuple[str, str]:
    """(plain text, html) from Gmail- or Graph-shaped JSON."""
    text = _first(message, "plaintextBody", "plainTextBody", "textBody", "text") or ""
    html = _first(message, "htmlBody", "html") or ""
    body = message.get("body")
    if isinstance(body, dict):
        content = body.get("content") or ""
        if str(body.get("contentType", "")).lower() == "html":
            html = html or content
        else:
            text = text or content
    elif isinstance(body, str) and not (text or html):
        if re.search(r"<(html|body|div|p|a|table)\b", body, re.I):
            html = body
        else:
            text = body
    return str(text), str(html)


def _attachment_meta(message: dict) -> list[tuple[str, str]]:
    out = []
    for a in message.get("attachments") or []:
        if isinstance(a, str):
            out.append((a, ""))
        elif isinstance(a, dict):
            name = _first(a, "name", "filename", "fileName", "title") or "attachment"
            ctype = _first(a, "contentType", "mimeType", "mime_type", "type") or ""
            out.append((str(name), str(ctype)))
    return out


def compose(
    message: dict,
    headers: str | None = None,
    attachment_files: list[Path] | None = None,
) -> bytes:
    """Build an RFC 5322 message from connector JSON (and optional headers / files)."""
    raw = _raw_message(message)
    if raw is not None and not attachment_files:
        return raw

    display_names = message.get("addressDisplayNames") if isinstance(message.get("addressDisplayNames"), dict) else None
    text, html = _bodies(message)

    body = EmailMessage(policy=policy.default)
    if text and html:
        body.set_content(text)
        body.add_alternative(html, subtype="html")
    elif html:
        body.set_content(html, subtype="html")
    else:
        body.set_content(text or "")

    downloaded = {p.name.lower(): p for p in (attachment_files or [])}
    for name, ctype in _attachment_meta(message):
        path = downloaded.pop(name.lower(), None)
        _add_attachment(body, name, ctype, path)
    for path in downloaded.values():
        _add_attachment(body, path.name, "", path)

    b_head, _, b_rest = body.as_bytes().partition(b"\n\n")

    if headers and headers.strip():
        top = strip_content_headers(headers)
    else:
        lines = []
        sender = _addresses(_first(message, "from", "sender"), display_names)
        if sender:
            lines.append("From: " + _fmt(sender[:1]))
        for field, keys in (("To", ("toRecipients", "to")), ("Cc", ("ccRecipients", "cc"))):
            addrs = _addresses(_first(message, *keys), display_names)
            if addrs:
                lines.append(f"{field}: {_fmt(addrs)}")
        reply_to = _addresses(_first(message, "replyTo", "reply_to"), display_names)
        if reply_to:
            lines.append("Reply-To: " + _fmt(reply_to))
        for field, keys in (
            ("Subject", ("subject",)),
            ("Date", ("date", "receivedDateTime", "sentDateTime")),
            ("Message-ID", ("internetMessageId", "messageId", "rfc822MessageId")),
        ):
            v = _first(message, *keys)
            if v:
                lines.append(f"{field}: {v}")
        top = "\n".join(re.sub(r"[\r\n]+", " ", line) for line in lines)

    return top.encode("utf-8", "surrogateescape") + b"\n" + b_head + b"\n\n" + b_rest


def _add_attachment(body: EmailMessage, name: str, ctype: str, path: Path | None) -> None:
    if not ctype or ctype.count("/") != 1:
        ctype = mimetypes.guess_type(name)[0] or "application/octet-stream"
    maintype, subtype = ctype.lower().split("/")
    if maintype in ("multipart", "message", "text"):
        maintype, subtype = "application", "octet-stream"
    data = path.read_bytes() if path else b""
    body.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    if path is None:
        body.get_payload()[-1][PLACEHOLDER_HEADER] = "not-downloaded"


# --- Triage: quick checks over many messages from metadata only ---------------------------

def triage_items(data: Any) -> list[dict]:
    """Normalise a list of connector search results (or {'messages': [...]})."""
    if isinstance(data, dict):
        data = _first(data, "messages", "value", "results", "threads") or []
    items = []
    for m in data if isinstance(data, list) else []:
        if not isinstance(m, dict):
            continue
        if isinstance(m.get("messages"), list) and m["messages"]:  # Gmail thread shape
            m = {**m["messages"][-1], **{k: v for k, v in m.items() if k != "messages"}}
        display_names = m.get("addressDisplayNames") if isinstance(m.get("addressDisplayNames"), dict) else None
        sender = _addresses(_first(m, "from", "sender"), display_names)
        name, addr = sender[0] if sender else ("", "")
        name = name or str(_first(m, "senderName", "fromName") or "")
        items.append({
            "id": str(_first(m, "id", "messageId") or ""),
            "from_name": name,
            "from": addr,
            "to": _addresses(_first(m, "toRecipients", "recipients", "to"), display_names),
            "subject": str(_first(m, "subject") or ""),
            "preview": str(_first(m, "snippet", "summary", "bodyPreview", "preview") or ""),
            "date": str(_first(m, "date", "receivedDateTime") or ""),
        })
    return items


def triage_message(item: dict) -> bytes:
    msg = EmailMessage(policy=policy.default)
    try:
        if item["from"] or item["from_name"]:
            msg["From"] = formataddr((item["from_name"], item["from"])) if item["from"] else item["from_name"]
        if item["to"]:
            msg["To"] = _fmt(item["to"])
        msg["Subject"] = re.sub(r"[\r\n]+", " ", item["subject"])
    except (ValueError, TypeError, IndexError):
        pass
    msg.set_content(item["preview"] or "")
    return msg.as_bytes()
