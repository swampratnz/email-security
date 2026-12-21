"""Attachments that can run code, harvest credentials, or pretend to be something else.

Files are inspected as bytes only: nothing is opened, executed, rendered or uploaded.
Each attachment's SHA-256 is recorded so it can be looked up in malware databases later.
"""

from __future__ import annotations

import io
import re
import zipfile

from ..models import Finding, Severity
from ..parse import Attachment, ParsedEmail
from ..attachment_content import attachment_links
from . import Context

CAT = "attachments"

EXECUTABLE = frozenset(
    "exe scr com pif bat cmd vbs vbe js jse wsf wsh hta msi msp ps1 psm1 psd1 lnk jar cpl reg "
    "dll appx appxbundle msix msixbundle application gadget chm xll url scf inf iqy slk "
    "sct wsc settingcontent-ms library-ms search-ms appref-ms".split()
)
DISK_IMAGE = frozenset("iso img vhd vhdx dmg".split())
WEB_PAGE = frozenset("html htm shtml xhtml mht mhtml svg svgz".split())
MACRO_OFFICE = frozenset("docm dotm xlsm xltm xlam xlsb pptm potm ppam ppsm sldm one onepkg".split())
LEGACY_OFFICE = frozenset("doc dot xls xlt ppt pps rtf".split())
ARCHIVE = frozenset("zip rar 7z gz tgz tar bz2 xz ace arj cab lzh z uue".split())
DOCUMENT = frozenset("pdf doc docx xls xlsx ppt pptx txt rtf jpg jpeg png gif csv odt".split())

_RTLO = "\u202e"
_BIDI_CONTROLS = re.compile("[\u202a-\u202e\u2066-\u2069]")


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _magic(data: bytes) -> str:
    if data.startswith(b"MZ"):
        return "windows-executable"
    if data.startswith(b"\x7fELF"):
        return "elf-executable"
    if data.startswith(b"%PDF"):
        return "pdf"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if data.startswith(b"Rar!"):
        return "rar"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    head = data[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script", b"<svg", b"<?xml")):
        return "markup"
    return ""


def _check(att: Attachment) -> list[tuple[str, Severity, str, str]]:
    """Return (id, severity, title, detail) tuples for one attachment."""
    out = []
    name = att.filename or ""
    ext = _ext(name)
    magic = _magic(att.payload)

    if _RTLO in name or _BIDI_CONTROLS.search(name):
        out.append((
            "attachments.bidi_filename", Severity.CRITICAL,
            "An attachment's name uses hidden characters to disguise its file type",
            "The filename contains text-direction control characters, which make, for example, "
            "'invoice\u202efdp.exe' display as 'invoiceexe.pdf'.",
        ))

    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-2] in DOCUMENT and ext in EXECUTABLE | WEB_PAGE | DISK_IMAGE:
        out.append((
            "attachments.double_extension", Severity.HIGH,
            "An attachment's name hides its real file type behind a fake one",
            f"'{name}' looks like a .{parts[-2]} file but is actually a .{ext} file.",
        ))
    if re.search(r"\s{5,}\.\w+$", name):
        out.append((
            "attachments.padded_name", Severity.HIGH,
            "An attachment's name is padded with spaces to hide its extension",
            f"'{name}' pushes its real extension out of view.",
        ))

    if magic in ("windows-executable", "elf-executable") or ext in EXECUTABLE:
        out.append((
            "attachments.executable", Severity.CRITICAL if ext not in EXECUTABLE else Severity.HIGH,
            "An attachment is a program or script",
            f"'{name or '(unnamed)'}' can run code on your computer if opened."
            + (f" It is disguised with a .{ext} extension." if ext and ext not in EXECUTABLE else ""),
        ))
    elif ext in DISK_IMAGE:
        out.append((
            "attachments.disk_image", Severity.HIGH,
            "An attachment is a disk image",
            f"'{name}' is a disk image, used to smuggle programs past security checks.",
        ))
    elif ext in WEB_PAGE or (magic == "markup" and ext not in ("xml", "txt", "csv", "ics", "")):
        out.append((
            "attachments.web_page", Severity.HIGH,
            "An attachment is a web page",
            f"'{name or '(unnamed)'}' opens in your browser and can show a fake login page that "
            "sends your password to the attacker. Legitimate senders rarely attach web pages.",
        ))
    elif ext in MACRO_OFFICE:
        out.append((
            "attachments.macro_document", Severity.HIGH,
            "An attachment is an Office document that can contain macros",
            f"'{name}' is a macro-enabled format. Never click 'Enable content' on documents "
            "you weren't expecting.",
        ))
    elif ext in LEGACY_OFFICE and magic == "ole":
        out.append((
            "attachments.legacy_office", Severity.LOW,
            "An attachment uses an old Office format that can contain macros",
            f"'{name}' uses a legacy format. Be cautious if it asks you to enable content.",
        ))

    if magic == "zip" and ext in ("docx", "xlsx", "pptx"):
        try:
            with zipfile.ZipFile(io.BytesIO(att.payload)) as z:
                if any(n.lower().endswith("vbaproject.bin") for n in z.namelist()):
                    out.append((
                        "attachments.hidden_macro", Severity.HIGH,
                        "An Office document contains hidden macros",
                        f"'{name}' contains macro code even though its extension says it can't.",
                    ))
        except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
            pass

    if ext == "pdf" and magic not in ("pdf", "") and magic:
        out.append((
            "attachments.type_mismatch", Severity.HIGH,
            "An attachment is not the file type its name claims",
            f"'{name}' is named as a PDF but its contents are a {magic} file.",
        ))
    if magic == "pdf":
        head = att.payload[:2_000_000]
        if re.search(rb"/(JavaScript|JS|Launch|EmbeddedFile)\b", head):
            out.append((
                "attachments.pdf_active_content", Severity.MEDIUM,
                "A PDF contains scripts, launch actions or embedded files",
                f"'{name}' contains active content, which is unusual for an ordinary document.",
            ))

    # Archive tools find a zip's directory at the end of the file, so junk bytes in front
    # of it don't stop it opening: check the structure, not just the first bytes.
    looks_zip = magic == "zip" or (
        (ext in ARCHIVE or ext in OOXML or not magic) and zipfile.is_zipfile(io.BytesIO(att.payload))
    )
    # A real Office or OpenDocument file is a zip with a fixed structure. Anything else
    # wearing that name is an archive in disguise, so inspect it as one.
    if looks_zip and not _is_office_container(att.payload, ext):
        out += _check_archive(att.payload, name)
    elif ext in ARCHIVE and not looks_zip and not att.placeholder:
        out.append((
            "attachments.archive", Severity.MEDIUM,
            "An attachment is an archive that couldn't be checked",
            f"'{name}' is a compressed archive in a format the analyzer can't open, so what's "
            "inside wasn't checked. Treat it with caution, especially if you weren't expecting it.",
        ))
    return out


OOXML = frozenset("docx docm xlsx xlsm pptx pptm".split())
OPENDOC = frozenset("odt ods odp".split())
_OTHER_ZIP_FORMATS = frozenset("jar apk epub".split())
NESTABLE = frozenset({"zip"}) | OOXML  # inner files worth opening
_MAX_ARCHIVE_DEPTH = 3
_MAX_ARCHIVE_ENTRIES = 1000
_MAX_INNER_BYTES = 20 * 1024 * 1024


def _is_office_container(data: bytes, ext: str) -> bool:
    """True only when a zip really has the structure its Office/OpenDocument name claims."""
    if ext in _OTHER_ZIP_FORMATS:
        return True
    if ext not in OOXML | OPENDOC:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = set(z.namelist())
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
        return False
    return "[Content_Types].xml" in names if ext in OOXML else "mimetype" in names


def _archive_members(data: bytes, depth: int = 0, budget: list[int] | None = None):
    """Yield (path, ZipInfo) for every entry, looking inside nested zips (bounded)."""
    budget = budget if budget is not None else [_MAX_ARCHIVE_ENTRIES]
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if budget[0] <= 0:
                return
            budget[0] -= 1
            yield info.filename, info
            if (depth + 1 < _MAX_ARCHIVE_DEPTH and _ext(info.filename) in NESTABLE
                    and not info.flag_bits & 0x1 and info.file_size <= _MAX_INNER_BYTES):
                try:
                    inner = z.read(info)
                    if zipfile.is_zipfile(io.BytesIO(inner)) and not _is_office_container(inner, _ext(info.filename)):
                        for path, inner_info in _archive_members(inner, depth + 1, budget):
                            yield f"{info.filename}/{path}", inner_info
                except (zipfile.BadZipFile, OSError, ValueError, RuntimeError, NotImplementedError):
                    continue


def _check_archive(data: bytes, name: str) -> list[tuple[str, Severity, str, str]]:
    out = []
    try:
        members = list(_archive_members(data))
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
        return [(
            "attachments.archive", Severity.MEDIUM,
            "An attachment is an archive that couldn't be checked",
            f"'{name}' looks like a zip file but couldn't be opened, so what's inside wasn't checked.",
        )]
    if any(info.flag_bits & 0x1 for _, info in members):
        out.append((
            "attachments.encrypted_archive", Severity.HIGH,
            "An attachment is a password-protected archive",
            f"'{name}' is encrypted, which stops security scanners from checking it. The "
            "password is usually in the email: a classic malware delivery trick.",
        ))
    risky = [p for p, _ in members if _ext(p) in EXECUTABLE | DISK_IMAGE | WEB_PAGE | MACRO_OFFICE]
    disguised = [p for p in risky if len(p.lower().rsplit("/", 1)[-1].split(".")) >= 3
                 and p.lower().rsplit("/", 1)[-1].split(".")[-2] in DOCUMENT]
    nested = any("/" in p and _ext(p.split("/", 1)[0]) in NESTABLE for p in risky)
    if risky:
        out.append((
            "attachments.archive_contains_risky", Severity.CRITICAL if disguised or nested else Severity.HIGH,
            "An archive contains programs, scripts or web pages",
            f"'{name}' contains: {', '.join(risky[:5])}."
            + (" A program named to look like a document is a classic malware trick." if disguised else "")
            + (" It's hidden inside another archive, a way to slip past scanners." if nested else ""),
        ))
    return out


def _content_findings(email: ParsedEmail) -> list[Finding]:
    """What's inside HTML attachments: login forms and script redirects."""
    findings = []
    for item in attachment_links(email):
        att = item.attachment
        ev = {"filename": att.filename, "sha256": att.sha256}
        if item.view and any(f.has_password for f in item.view.forms):
            findings.append(Finding(
                "attachments.login_form", CAT, Severity.CRITICAL,
                "An attachment is a fake sign-in page",
                f"'{att.filename}' opens in your browser as a page asking for a password. Real "
                "organisations never send sign-in pages as attachments; whatever you type goes "
                "to the attacker.", ev))
        if item.script_redirects:
            findings.append(Finding(
                "attachments.script_redirect", CAT, Severity.HIGH,
                "An attachment redirects your browser to a website",
                f"'{att.filename}' contains code that sends your browser to another site as soon "
                "as it opens, a common way to deliver a fake sign-in page.",
                {**ev, "targets": item.script_redirects[:5]}))
    return findings


def analyze(email: ParsedEmail, ctx: Context) -> list[Finding]:
    findings = []
    ctx.facts["attachments"] = [
        {"filename": a.filename, "content_type": a.content_type,
         "size": None if a.placeholder else a.size, "sha256": None if a.placeholder else a.sha256,
         "contents_checked": not a.placeholder}
        for a in email.attachments
    ]
    for att in email.attachments:
        for fid, sev, title, detail in _check(att):
            findings.append(
                Finding(fid, CAT, sev, title, detail,
                        {"filename": att.filename, "content_type": att.content_type,
                         "sha256": None if att.placeholder else att.sha256, "size": None if att.placeholder else att.size})
            )
    return findings + _content_findings(email)
