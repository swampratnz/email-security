"""Look inside attachments that carry links: HTML/SVG pages and PDFs.

Much phishing now arrives as an attachment rather than a link in the email: an HTML file
that opens a fake login page in the browser, or a PDF with a single "View document" link.
This module pulls out their links, forms and script redirects so the normal link and
look-alike checks can run on them. Nothing is rendered or executed; files are read as
bytes, with limits on how much is read and decompressed.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field

from .html_reader import HtmlView, read_html
from .parse import Attachment, ParsedEmail

_WEB_EXTENSIONS = ("html", "htm", "shtml", "xhtml", "svg", "svgz", "mht", "mhtml")
_MAX_HTML_BYTES = 5 * 1024 * 1024
_MAX_PDF_SCAN = 20 * 1024 * 1024
_MAX_PDF_STREAMS = 300
_MAX_INFLATE_PER_STREAM = 5 * 1024 * 1024
_MAX_INFLATE_TOTAL = 20 * 1024 * 1024
_MAX_LINKS_PER_FILE = 200

# window.location = "...", location.href='...', location.replace("..."), window.open("...")
_SCRIPT_REDIRECT = re.compile(
    r"""(?:(?:window|document|top|self)\.)?location(?:\.href)?\s*=\s*["']([^"'\s]{4,2000})["']"""
    r"""|location\.(?:replace|assign)\(\s*["']([^"'\s]{4,2000})["']"""
    r"""|window\.open\(\s*["']([^"'\s]{4,2000})["']""",
    re.I,
)
_PDF_URI = re.compile(rb"/URI\s*(?:\((.{1,2000}?)(?<!\\)\)|<([0-9A-Fa-f\s]{2,4000})>)", re.S)
_PDF_STREAM = re.compile(rb"stream\r?\n")


@dataclass
class AttachmentLinks:
    attachment: Attachment
    kind: str  # "html" or "pdf"
    links: list[tuple[str, str]] = field(default_factory=list)  # (href, visible text)
    view: HtmlView | None = None  # HTML attachments only
    script_redirects: list[str] = field(default_factory=list)


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _is_web_page(att: Attachment) -> bool:
    if _ext(att.filename) in _WEB_EXTENSIONS or att.content_type in ("text/html", "image/svg+xml"):
        return True
    head = att.payload[:512].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html", b"<svg"))


def _html_links(att: Attachment) -> AttachmentLinks:
    text = att.payload[:_MAX_HTML_BYTES].decode("utf-8", "replace")
    view = read_html(text)
    found = AttachmentLinks(att, "html", view=view)
    found.links = [(link.href, link.text) for link in view.links][:_MAX_LINKS_PER_FILE]
    found.links += [(form.action, "") for form in view.forms if form.action]
    for m in _SCRIPT_REDIRECT.finditer(text):
        found.script_redirects.append(next(g for g in m.groups() if g))
        if len(found.script_redirects) >= 20:
            break
    found.links += [(u, "") for u in found.script_redirects]
    return found


def _pdf_string(raw: bytes) -> str:
    """Decode a PDF literal string's common escapes."""
    raw = re.sub(rb"\\([()\\])", rb"\1", raw)
    return raw.decode("latin-1", "replace").strip()


def _pdf_uris(data: bytes) -> list[str]:
    uris: list[str] = []

    def scan(chunk: bytes) -> None:
        for m in _PDF_URI.finditer(chunk):
            if m.group(1) is not None:
                uris.append(_pdf_string(m.group(1)))
            else:
                hexdigits = re.sub(rb"\s", b"", m.group(2))
                try:
                    uris.append(bytes.fromhex(hexdigits.decode("ascii")).decode("latin-1").strip())
                except ValueError:
                    pass
            if len(uris) >= _MAX_LINKS_PER_FILE:
                return

    data = data[:_MAX_PDF_SCAN]
    scan(data)
    # Link annotations are often inside compressed object streams: inflate each stream
    # (bounded) and scan it too.
    inflated_total = 0
    for count, m in enumerate(_PDF_STREAM.finditer(data)):
        if count >= _MAX_PDF_STREAMS or inflated_total >= _MAX_INFLATE_TOTAL or len(uris) >= _MAX_LINKS_PER_FILE:
            break
        end = data.find(b"endstream", m.end())
        if end == -1:
            break
        try:
            inflated = zlib.decompressobj().decompress(data[m.end():end], _MAX_INFLATE_PER_STREAM)
        except zlib.error:
            continue
        inflated_total += len(inflated)
        if b"/URI" in inflated:
            scan(inflated)
    return [u for u in uris if u][:_MAX_LINKS_PER_FILE]


def attachment_links(email: ParsedEmail) -> list[AttachmentLinks]:
    """Links, forms and redirects inside the message's HTML, SVG and PDF attachments."""
    out = []
    for att in email.attachments:
        if att.placeholder or not att.payload:
            continue
        if _is_web_page(att):
            out.append(_html_links(att))
        elif att.payload.lstrip()[:5] == b"%PDF-" or _ext(att.filename) == "pdf":
            found = AttachmentLinks(att, "pdf")
            found.links = [(u, "") for u in _pdf_uris(att.payload)]
            if found.links:
                out.append(found)
    return out
