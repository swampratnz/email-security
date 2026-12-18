"""Parse a raw RFC 5322 message into the pieces the analyzers need.

Phishing mail is often deliberately malformed, so every step here degrades gracefully:
a header that won't parse becomes an empty value, never an exception.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage, Message
from email.header import decode_header, make_header
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr

from .domains import normalise_host
from .html_reader import HtmlView, read_html
from .outlook_msg import MsgError, is_msg, msg_to_mime

# Gmail's "Show original" page puts a summary table above the message source; when a
# user pastes the whole page, skip down to the first real header line.
_TOP_HEADER = re.compile(rb"^(Delivered-To|Received|Return-Path|ARC-[A-Za-z-]+|DKIM-Signature|Authentication-Results|X-Received):", re.I | re.M)
_ANY_HEADER = re.compile(rb"^[!-9;-~]+:")


@dataclass
class Address:
    display_name: str
    address: str

    @property
    def domain(self) -> str:
        if "@" not in self.address:
            return ""
        return normalise_host(self.address.rsplit("@", 1)[1])


@dataclass
class Attachment:
    filename: str
    content_type: str
    payload: bytes = field(repr=False)
    # Known only by name (e.g. from a mail connector); contents were not available.
    placeholder: bool = False

    @property
    def size(self) -> int:
        return len(self.payload)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.payload).hexdigest()


@dataclass
class ParsedEmail:
    headers: list[tuple[str, str]]
    from_: list[Address]
    reply_to: list[Address]
    return_path: str
    subject: str
    date: str
    message_id: str
    text_body: str
    html_body: str
    html: HtmlView
    attachments: list[Attachment]
    raw_from: str = ""
    recipients: list[Address] = field(default_factory=list)
    # "eml", "headers_only", "outlook_msg", "outlook_msg_no_headers", "outlook_msg_unreadable",
    # or set by the caller: "connector", "connector_with_headers", "triage"
    source: str = "eml"
    notes: list[str] = field(default_factory=list)

    def header_values(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def sender(self) -> Address | None:
        return self.from_[0] if self.from_ else None

    @property
    def visible_text(self) -> str:
        """What the recipient reads: the rendered HTML if there is any, else plain text."""
        return self.html.visible_text if self.html_body else self.text_body


def _header_str(msg: Message, name: str) -> str:
    try:
        value = msg.get(name)
    except Exception:  # noqa: BLE001 - malformed header
        return ""
    return str(value) if value is not None else ""


def _raw_header(msg: Message, name: str) -> str:
    """The header as written by the sender, unfolded, with encoded-words decoded.

    Address headers are read this way rather than through the email policy's parser,
    which silently rewrites some malformed addresses (see ``_addresses``).
    """
    name = name.lower()
    for k, v in msg.raw_items():
        if k.lower() != name:
            continue
        v = re.sub(r"\r?\n[ \t]", " ", str(v)).strip()
        try:
            return str(make_header(decode_header(v)))
        except Exception:  # noqa: BLE001 - bad charset or encoding
            return v
    return ""


def _all_headers(msg: Message) -> list[tuple[str, str]]:
    """Every header in order, as raw text (unfolded, encoded-words decoded).

    Deliberately avoids the email policy's structured header parsing, which raises on
    some malformed input in some Python versions.
    """
    out = []
    for k, v in msg.raw_items():
        v = re.sub(r"\r?\n[ \t]", " ", str(v)).strip()
        try:
            v = str(make_header(decode_header(v)))
        except Exception:  # noqa: BLE001
            pass
        out.append((k, v))
    return out


_ANGLE_ADDR = re.compile(r"^\s*(.*?)\s*<\s*([^<>\s]+@[^<>\s]+)\s*>\s*$", re.S)


def _addresses(raw: str) -> list[Address]:
    if not raw:
        return []
    # A single 'name <addr>' header: mail apps deliver to and display the angle-bracket
    # address, whatever the name contains. Python's parser can instead pick an address
    # out of an unquoted display name ('a@b.example <real@evil.example>'), which would
    # let an attacker choose which sender we analyse. Follow the mail apps.
    m = _ANGLE_ADDR.match(raw)
    if m and "<" not in m.group(1):
        name = m.group(1).strip()
        if len(name) >= 2 and name[0] == name[-1] == '"':
            name = name[1:-1]
        return [Address(name.strip(), m.group(2).strip())]
    pairs = getaddresses([raw])
    return [Address(name.strip(), addr.strip()) for name, addr in pairs if name or addr]


def _decode_part(part: Message) -> str:
    try:
        content = part.get_content()  # type: ignore[attr-defined]
        if isinstance(content, str):
            return content
    except Exception:  # noqa: BLE001 - unknown charset, bad encoding
        pass
    payload = part.get_payload(decode=True) or b""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _is_attachment(part: Message) -> bool:
    disposition = (part.get("Content-Disposition") or "").lower()
    return disposition.startswith("attachment") or bool(part.get_filename())


def strip_show_original_preamble(raw: bytes) -> bytes:
    """Drop text pasted above the message source, such as Gmail's "Show original" summary.

    Only applies when the input does not already start with a header line, so a normal
    message is never truncated.
    """
    if _ANY_HEADER.match(raw):
        return raw
    m = _TOP_HEADER.search(raw)
    return raw[m.start():] if m else raw


def parse_message(raw: bytes | str, source: str | None = None) -> ParsedEmail:
    """Parse a message. ``source`` overrides the detected input kind (see ParsedEmail.source);
    it is passed in by the caller, never read from the message, so a sender can't set it."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="surrogateescape")
    source_override, source, notes = source, "eml", []
    if is_msg(raw):
        try:
            conv = msg_to_mime(raw)
            raw = conv.mime
            source = "outlook_msg" if conv.has_transport_headers else "outlook_msg_no_headers"
            if conv.rtf_only:
                notes.append("The .msg file stores its body only as RTF, which is not read; links and text in the body were not checked.")
        except MsgError:
            raw, source = b"", "outlook_msg_unreadable"
    raw = strip_show_original_preamble(raw.lstrip())
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        if _is_attachment(part) or ctype not in ("text/plain", "text/html"):
            if ctype.startswith("multipart/"):
                continue
            payload = part.get_payload(decode=True) or b""
            if isinstance(payload, str):
                payload = payload.encode("utf-8", errors="replace")
            # message/rfc822 attachments: keep the bytes of the embedded message.
            if not payload and ctype == "message/rfc822":
                payload = part.as_bytes()
            filename = ""
            try:
                filename = part.get_filename() or ""
            except Exception:  # noqa: BLE001
                pass
            if filename or payload:
                placeholder = not payload and part.get("X-Phishcheck-Placeholder") is not None
                attachments.append(Attachment(filename=filename, content_type=ctype, payload=payload, placeholder=placeholder))
            continue
        (html_parts if ctype == "text/html" else text_parts).append(_decode_part(part))

    html_body = "\n".join(html_parts)
    raw_from = _raw_header(msg, "From")
    return_path = parseaddr(_header_str(msg, "Return-Path"))[1]

    headers = _all_headers(msg)
    text_body = "\n".join(text_parts)
    if (source == "eml" and not text_body.strip() and not html_body.strip() and not attachments
            and any(k.lower() in ("received", "authentication-results") for k, _ in headers)):
        source = "headers_only"

    return ParsedEmail(
        headers=headers,
        from_=_addresses(raw_from),
        reply_to=_addresses(_raw_header(msg, "Reply-To")),
        return_path=return_path,
        subject=_header_str(msg, "Subject"),
        date=_header_str(msg, "Date"),
        message_id=_header_str(msg, "Message-ID"),
        text_body=text_body,
        html_body=html_body,
        html=read_html(html_body) if html_body else HtmlView(),
        attachments=attachments,
        raw_from=raw_from,
        recipients=_addresses(_raw_header(msg, "Delivered-To")) or _addresses(_raw_header(msg, "To")),
        source=source if not source_override else source_override,
        notes=notes,
    )
