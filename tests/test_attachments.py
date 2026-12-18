import io
import zipfile

import pytest

from phishcheck import analyze

from conftest import ids, make_message


def with_attachment(name: str, data: bytes, ctype: str = "application/octet-stream") -> bytes:
    return make_message(attachments=[(name, data, ctype)])


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


@pytest.mark.parametrize(
    "name, data, finding, level",
    [
        ("setup.exe", b"MZ\x90\x00rest", "attachments.executable", "suspicious"),
        ("invoice.pdf.exe", b"MZ\x90\x00", "attachments.double_extension", "high_risk"),
        ("report.pdf", b"MZ\x90\x00", "attachments.executable", "high_risk"),
        ("invoice\u202efdp.exe", b"MZ", "attachments.bidi_filename", "high_risk"),
        ("Remittance.html", b"<html><form action='https://evil.example'>", "attachments.web_page", "suspicious"),
        ("statement.svg", b"<svg><script>location='x'</script></svg>", "attachments.web_page", "suspicious"),
        ("order.iso", b"\x00" * 100, "attachments.disk_image", "suspicious"),
        ("budget.xlsm", zip_bytes({"xl/vbaProject.bin": b"x"}), "attachments.macro_document", "suspicious"),
        ("budget.docx", zip_bytes({"word/vbaProject.bin": b"x", "word/document.xml": b"<x/>"}), "attachments.hidden_macro", "suspicious"),
        ("files.zip", zip_bytes({"invoice.js": b"WScript"}), "attachments.archive_contains_risky", "suspicious"),
        ("doc.pdf", b"%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>", "attachments.pdf_active_content", "no_red_flags_found"),
    ],
)
def test_attachment_findings(name, data, finding, level):
    r = analyze(with_attachment(name, data))
    assert finding in ids(r), ids(r)
    assert r.level == level, r.to_text()


def test_ordinary_attachments_are_fine():
    r = analyze(make_message(attachments=[
        ("photo.jpg", b"\xff\xd8\xff\xe0rest", "image/jpeg"),
        ("minutes.pdf", b"%PDF-1.7\nplain document", "application/pdf"),
        ("notes.zip", zip_bytes({"notes.txt": b"hi"}), "application/zip"),
    ]))
    assert r.level == "no_red_flags_found", r.to_text()


def test_encrypted_zip_flag_detected():
    data = bytearray(zip_bytes({"invoice.pdf": b"%PDF"}))
    # Set the 'encrypted' general-purpose flag bit in local and central directory headers.
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):
        i = data.find(sig)
        off = 6 if sig == b"PK\x03\x04" else 8
        data[i + off] |= 0x01
    r = analyze(with_attachment("invoice.zip", bytes(data), "application/zip"))
    assert "attachments.encrypted_archive" in ids(r)


def test_attachment_hash_is_reported():
    r = analyze(with_attachment("a.bin", b"abc"))
    att = r.to_dict()["message"]["attachments"][0]
    assert att["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
