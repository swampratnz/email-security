"""Read Outlook .msg files with the standard library, and rebuild them as MIME.

A .msg file is an OLE Compound File ([MS-CFB]) holding MAPI properties ([MS-OXMSG]).
Classic Outlook saves messages in this format by default, and it keeps the original
internet headers (``PR_TRANSPORT_MESSAGE_HEADERS``), which carry the sender
authentication results. Exports to .eml from new Outlook and Outlook on the web can lose
those headers, so .msg is often the better source for Microsoft 365 mail.

The input is attacker-controlled, so every structure is bounds-checked and every chain
is guarded against loops. Anything malformed raises :class:`MsgError`.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage

from .connectors import strip_content_headers

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ENDOFCHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_NOSTREAM = 0xFFFFFFFF
_MAX_DEPTH = 8
_MAX_ENTRIES = 50_000
_MAX_ATTACHMENTS = 200


class MsgError(ValueError):
    """The file is not a readable .msg / compound file."""


def is_msg(data: bytes) -> bool:
    return data[:8] == OLE_MAGIC


@dataclass
class _Entry:
    name: str
    kind: int  # 1 storage, 2 stream, 5 root
    left: int
    right: int
    child: int
    start: int
    size: int
    children: dict[str, "_Entry"] = field(default_factory=dict)


class CompoundFile:
    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or not is_msg(data):
            raise MsgError("not an OLE compound file")
        self.data = data
        # Total bytes all reads may return. A real file reads each byte about once; a
        # crafted one can point many entries at the same data to exhaust memory.
        self.budget = 4 * len(data) + (1 << 20)
        major, _, sector_shift, mini_shift = struct.unpack_from("<HHHH", data, 0x1A)
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise MsgError("unsupported sector size")
        self.ss = 1 << sector_shift
        self.mss = 1 << mini_shift
        (n_fat, first_dir, _txn, self.cutoff, first_minifat, _n_minifat,
         first_difat, n_difat) = struct.unpack_from("<IIIIIIII", data, 0x2C)
        self.major = major
        self.n_sectors = max(0, (len(data) - self.ss + self.ss - 1) // self.ss)

        fat_sectors = [s for s in struct.unpack_from("<109I", data, 0x4C)[: min(n_fat, 109)] if s < self.n_sectors]
        sec, seen = first_difat, set()
        for _ in range(min(n_difat, self.n_sectors)):
            if sec >= self.n_sectors or sec in seen:
                break
            seen.add(sec)
            entries = struct.unpack(f"<{self.ss // 4}I", self._sector(sec))
            fat_sectors += [s for s in entries[:-1] if s < self.n_sectors]
            sec = entries[-1]
        fat_sectors = fat_sectors[:n_fat]
        self.fat = list(struct.unpack(f"<{len(fat_sectors) * self.ss // 4}I", b"".join(self._sector(s) for s in fat_sectors)))

        dir_bytes = self._read_chain(first_dir, self.fat, self._sector)
        self.entries = [self._entry(dir_bytes[i:i + 128]) for i in range(0, min(len(dir_bytes), _MAX_ENTRIES * 128), 128)]
        if not self.entries or self.entries[0].kind != 5:
            raise MsgError("missing root entry")
        root = self.entries[0]
        self.ministream = self._read_chain(root.start, self.fat, self._sector)[: root.size]
        self.minifat = []
        if first_minifat < self.n_sectors:
            raw = self._read_chain(first_minifat, self.fat, self._sector)
            self.minifat = list(struct.unpack(f"<{len(raw) // 4}I", raw[: len(raw) // 4 * 4]))
        self._link()
        self.root = root

    def _sector(self, n: int) -> bytes:
        off = (n + 1) * self.ss
        chunk = self.data[off: off + self.ss]
        return chunk.ljust(self.ss, b"\0")

    def _read_chain(self, start: int, fat: list[int], reader) -> bytes:
        out, seen, s = [], set(), start
        while s < len(fat) and s not in seen:
            seen.add(s)
            chunk = reader(s)
            self.budget -= len(chunk)
            if self.budget < 0:
                raise MsgError("file asks for far more data than it contains")
            out.append(chunk)
            s = fat[s]
        return b"".join(out)

    def _mini_sector(self, n: int) -> bytes:
        return self.ministream[n * self.mss: (n + 1) * self.mss].ljust(self.mss, b"\0")

    def _entry(self, raw: bytes) -> _Entry:
        raw = raw.ljust(128, b"\0")
        name_len = min(struct.unpack_from("<H", raw, 64)[0], 64)
        name = raw[: max(0, name_len - 2)].decode("utf-16-le", "replace")
        kind = raw[66]
        left, right, child = struct.unpack_from("<III", raw, 68)
        start = struct.unpack_from("<I", raw, 116)[0]
        size = struct.unpack_from("<Q", raw, 120)[0]
        if self.major == 3:
            size &= 0xFFFFFFFF
        return _Entry(name, kind, left, right, child, start, size)

    def _link(self) -> None:
        """Attach each storage's children (a binary tree of siblings) as a dict.

        Every entry gets at most one parent, so a crafted file can't make storages share
        subtrees and blow the walk up exponentially; the total work is linear.
        """
        assigned = {0}
        queue = [(0, 0)]
        while queue:
            idx, depth = queue.pop()
            parent = self.entries[idx]
            stack, seen = [parent.child], set()
            while stack:
                i = stack.pop()
                if i == _NOSTREAM or i >= len(self.entries) or i in seen:
                    continue
                seen.add(i)
                e = self.entries[i]
                stack += [e.left, e.right]
                if i in assigned:
                    continue
                assigned.add(i)
                parent.children[e.name.upper()] = e
                if e.kind == 1 and depth < _MAX_DEPTH:
                    queue.append((i, depth + 1))

    def read(self, e: _Entry) -> bytes:
        if e.kind != 2:
            raise MsgError("not a stream")
        if e.size < self.cutoff:
            data = self._read_chain(e.start, self.minifat, self._mini_sector)
        else:
            data = self._read_chain(e.start, self.fat, self._sector)
        return data[: e.size]


def _prop(cf: CompoundFile, storage: _Entry, prop_id: str, codepage: str = "cp1252"):
    for ptype in ("001F", "001E", "0102"):
        e = storage.children.get(f"__SUBSTG1.0_{prop_id}{ptype}".upper())
        if e is None or e.kind != 2:
            continue
        data = cf.read(e)
        if ptype == "001F":
            return data.decode("utf-16-le", "replace").rstrip("\0")
        if ptype == "001E":
            return data.decode(codepage, "replace").rstrip("\0")
        return data
    return None


def _decode_html(data) -> str:
    if isinstance(data, str):
        return data
    m = re.search(rb"charset=[\"']?([\w-]+)", data[:4096], re.I)
    for enc in ([m.group(1).decode("ascii", "ignore")] if m else []) + ["utf-8", "cp1252"]:
        try:
            return data.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", "replace")


@dataclass
class MsgConversion:
    mime: bytes
    has_transport_headers: bool
    rtf_only: bool


def _convert(cf: CompoundFile, storage: _Entry, depth: int) -> MsgConversion:
    headers = _prop(cf, storage, "007D")
    text = _prop(cf, storage, "1000")
    html = _prop(cf, storage, "1013")
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")

    body = EmailMessage(policy=policy.default)
    if text and html:
        body.set_content(text)
        body.add_alternative(_decode_html(html), subtype="html")
    elif html:
        body.set_content(_decode_html(html), subtype="html")
    else:
        body.set_content(text or "")

    attached = 0
    for name, entry in sorted(storage.children.items()):
        if not name.startswith("__ATTACH_VERSION1.0_#") or entry.kind != 1:
            continue
        attached += 1
        if attached > _MAX_ATTACHMENTS:
            break
        fname = _prop(cf, entry, "3707") or _prop(cf, entry, "3704") or _prop(cf, entry, "3001") or "attachment"
        if isinstance(fname, bytes):
            fname = fname.decode("utf-8", "replace")
        mime = _prop(cf, entry, "370E")
        if not isinstance(mime, str) or mime.count("/") != 1:
            mime = "application/octet-stream"
        data = _prop(cf, entry, "3701")
        embedded = entry.children.get("__SUBSTG1.0_3701000D")
        if embedded is not None and embedded.kind == 1 and depth < 2:
            data = _convert(cf, embedded, depth + 1).mime
            stem = re.sub(r"\.(msg|eml)$", "", fname, flags=re.I)
            mime, fname = "application/octet-stream", stem + ".eml"
        if not isinstance(data, bytes):
            continue
        maintype, subtype = mime.lower().split("/")
        if maintype in ("multipart", "message"):
            maintype, subtype = "application", "octet-stream"
        body.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)

    body_bytes = body.as_bytes()
    b_head, _, b_rest = body_bytes.partition(b"\n\n")

    if headers:
        top = strip_content_headers(headers)
    else:
        lines = []
        sender_name = _prop(cf, storage, "0C1A") or ""
        sender_addr = _prop(cf, storage, "5D01") or _prop(cf, storage, "0C1F") or ""
        subject = _prop(cf, storage, "0037") or ""
        to = _prop(cf, storage, "0E04") or ""
        if sender_addr or sender_name:
            addr = sender_addr if isinstance(sender_addr, str) and "@" in sender_addr else ""
            lines.append(f"From: {sender_name} <{addr}>" if addr else f"From: {sender_name}")
        if isinstance(to, str) and to:
            lines.append(f"To: {to}")
        if isinstance(subject, str):
            lines.append(f"Subject: {subject}")
        top = "\n".join(line.replace("\r", " ").replace("\n", " ") for line in lines)

    mime_bytes = top.encode("utf-8", "surrogateescape") + b"\n" + b_head + b"\n\n" + b_rest
    rtf_only = not text and not html and _prop(cf, storage, "1009") is not None
    return MsgConversion(mime=mime_bytes, has_transport_headers=bool(headers), rtf_only=rtf_only)


def msg_to_mime(data: bytes) -> MsgConversion:
    """Convert a .msg file to an RFC 5322 message. Raises MsgError if unreadable."""
    try:
        cf = CompoundFile(data)
        return _convert(cf, cf.root, 0)
    except MsgError:
        raise
    except (struct.error, IndexError, ValueError, TypeError, MemoryError) as exc:
        raise MsgError(f"malformed .msg file: {exc}") from exc
