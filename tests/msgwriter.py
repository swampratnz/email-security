"""Minimal writer for OLE compound files / Outlook .msg, used only to build test fixtures.

Writes version 3 files (512-byte sectors) with a mini stream for small streams, which
is the layout Outlook itself produces. Verified against the independent ``olefile``
reader during development.
"""

from __future__ import annotations

import struct

ENDOFCHAIN = 0xFFFFFFFE
FREESECT = 0xFFFFFFFF
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF
SS, MSS, CUTOFF = 512, 64, 4096


def _entry(name: str, kind: int, child=NOSTREAM, right=NOSTREAM, start=ENDOFCHAIN, size=0) -> bytes:
    raw_name = (name + "\0").encode("utf-16-le") if name else b""
    return (
        raw_name.ljust(64, b"\0")
        + struct.pack("<HBB", len(raw_name), kind, 1)
        + struct.pack("<III", NOSTREAM, right, child)
        + b"\0" * 16 + b"\0" * 4 + b"\0" * 16
        + struct.pack("<IQ", start, size)
    )


def build_cfb(tree: dict) -> bytes:
    """tree: {name: bytes (stream) | dict (storage)}"""
    sectors: list[bytes] = []
    fat: list[int] = []

    def alloc(data: bytes) -> int:
        n = (len(data) + SS - 1) // SS
        if n == 0:
            return ENDOFCHAIN
        start = len(sectors)
        for i in range(n):
            sectors.append(data[i * SS:(i + 1) * SS].ljust(SS, b"\0"))
            fat.append(start + i + 1 if i < n - 1 else ENDOFCHAIN)
        return start

    mini = bytearray()
    minifat: list[int] = []

    def alloc_mini(data: bytes) -> int:
        n = (len(data) + MSS - 1) // MSS
        if n == 0:
            return ENDOFCHAIN
        start = len(mini) // MSS
        mini.extend(data.ljust(n * MSS, b"\0"))
        for i in range(n):
            minifat.append(start + i + 1 if i < n - 1 else ENDOFCHAIN)
        return start

    # Flatten the tree: (name, kind, data, child_indexes)
    nodes: list[list] = [["Root Entry", 5, None, []]]

    def add(parent: int, subtree: dict) -> None:
        for name, value in subtree.items():
            idx = len(nodes)
            nodes[parent][3].append(idx)
            if isinstance(value, dict):
                nodes.append([name, 1, None, []])
                add(idx, value)
            else:
                nodes.append([name, 2, value, []])

    add(0, tree)

    starts, sizes = {}, {}
    for i, (_, kind, data, _) in enumerate(nodes):
        if kind == 2:
            sizes[i] = len(data)
            starts[i] = alloc(data) if len(data) >= CUTOFF else alloc_mini(data)
    root_start = alloc(bytes(mini))
    minifat_start = alloc(struct.pack(f"<{len(minifat)}I", *minifat)) if minifat else ENDOFCHAIN
    n_minifat = (len(minifat) * 4 + SS - 1) // SS

    entries = []
    for i, (name, kind, _, children) in enumerate(nodes):
        child = children[0] if children else NOSTREAM
        # Siblings as a right-leaning chain.
        right = NOSTREAM
        for siblings in (n[3] for n in nodes):
            if i in siblings:
                pos = siblings.index(i)
                right = siblings[pos + 1] if pos + 1 < len(siblings) else NOSTREAM
        if kind == 5:
            entries.append(_entry(name, kind, child=child, start=root_start, size=len(mini)))
        elif kind == 1:
            entries.append(_entry(name, kind, child=child, right=right, start=0, size=0))
        else:
            entries.append(_entry(name, kind, right=right, start=starts[i], size=sizes[i]))
    while len(entries) % 4:
        entries.append(_entry("", 0))
    dir_start = alloc(b"".join(entries))

    n_fat = 1
    while (len(fat) + n_fat) > n_fat * (SS // 4):
        n_fat += 1
    fat_sector_ids = list(range(len(sectors), len(sectors) + n_fat))
    fat += [FATSECT] * n_fat
    fat += [FREESECT] * (n_fat * (SS // 4) - len(fat))
    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    for i in range(n_fat):
        sectors.append(fat_bytes[i * SS:(i + 1) * SS])

    difat = fat_sector_ids + [FREESECT] * (109 - len(fat_sector_ids))
    header = (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 16
        + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + b"\0" * 6
        + struct.pack("<IIIIIIIII", 0, n_fat, dir_start, 0, CUTOFF, minifat_start, n_minifat, ENDOFCHAIN, 0)
        + struct.pack("<109I", *difat)
    )
    assert len(header) == 512
    return header + b"".join(sectors)


def _u(s: str) -> bytes:
    return s.encode("utf-16-le")


def make_msg(
    *,
    transport_headers: str | None = None,
    subject: str = "",
    sender_name: str = "",
    sender_email: str = "",
    body: str | None = None,
    html: bytes | None = None,
    attachments: list[tuple[str, bytes, str]] = (),
) -> bytes:
    root: dict = {"__properties_version1.0": b"\0" * 32}
    if transport_headers is not None:
        root["__substg1.0_007D001F"] = _u(transport_headers)
    if subject:
        root["__substg1.0_0037001F"] = _u(subject)
    if sender_name:
        root["__substg1.0_0C1A001F"] = _u(sender_name)
    if sender_email:
        root["__substg1.0_5D01001F"] = _u(sender_email)
    if body is not None:
        root["__substg1.0_1000001F"] = _u(body)
    if html is not None:
        root["__substg1.0_10130102"] = html
    for i, (name, data, mime) in enumerate(attachments):
        root[f"__attach_version1.0_#{i:08X}"] = {
            "__properties_version1.0": b"\0" * 8,
            "__substg1.0_3707001F": _u(name),
            "__substg1.0_370E001F": _u(mime),
            "__substg1.0_37010102": data,
        }
    return build_cfb(root)
