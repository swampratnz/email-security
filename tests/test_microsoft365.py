"""Microsoft 365: header formats, filter verdicts, and Outlook .msg files."""

import random

import pytest

from phishcheck import analyze
from phishcheck.analyzers.auth import parse_authentication_results
from phishcheck.outlook_msg import MsgError, msg_to_mime

from conftest import fixture_bytes, ids, make_message
from msgwriter import make_msg

M365_AR = (
    "spf=pass (sender IP is 192.0.2.1) smtp.mailfrom=contoso.com; dkim=pass "
    "(signature was verified) header.d=contoso.com;dmarc=pass action=none "
    "header.from=contoso.com;compauth=pass reason=100"
)


# --- Authentication-Results without an authserv-id -------------------------------------

def test_parse_microsoft_authentication_results():
    ar = parse_authentication_results(M365_AR)
    assert ar.authserv_id == ""
    assert [r.method for r in ar.results] == ["spf", "dkim", "dmarc", "compauth"]
    assert ar.get("compauth")[0].props["reason"] == "100"
    assert ar.get("dmarc")[0].props["action"] == "none"


def test_microsoft_pass_is_recognised():
    r = analyze(make_message(from_="a@contoso.com", auth=M365_AR))
    assert "auth.dmarc_pass" in ids(r)
    a = r.to_dict()["authentication"]
    assert a["spf"] == "pass" and a["compauth"] == "pass"


def test_compauth_fail_without_dmarc_fail():
    r = analyze(make_message(from_="a@contoso.com",
                             auth="spf=none smtp.mailfrom=x.example;dmarc=none action=none header.from=contoso.com;compauth=fail reason=001"))
    f = next(f for f in r.findings if f.id == "auth.compauth_fail")
    assert "implicit" in f.detail


def test_compauth_not_double_counted_with_dmarc_fail():
    r = analyze(make_message(from_="a@contoso.com",
                             auth="spf=fail smtp.mailfrom=contoso.com;dmarc=fail action=quarantine header.from=contoso.com;compauth=fail reason=000"))
    assert "auth.dmarc_fail" in ids(r)
    assert "auth.compauth_fail" not in ids(r)


def test_bestguesspass_is_informational():
    r = analyze(make_message(from_="a@small.example",
                             auth="spf=pass smtp.mailfrom=small.example;dmarc=bestguesspass action=none header.from=small.example;compauth=pass reason=109"))
    assert "auth.dmarc_bestguess" in ids(r)
    assert r.level == "no_red_flags_found"


# --- Microsoft filter verdicts -----------------------------------------------------------

def test_phish_allowed_into_inbox_by_rule():
    r = analyze(fixture_bytes("m365_inbox_phish_allowlisted.eml"))
    assert {"provider.microsoft_phsh", "provider.filter_overridden", "links.free_hosting"} <= ids(r)
    assert r.level == "high_risk"
    assert r.to_dict()["provider_verdict"]["filter_verdict"] == "SKA"


def test_clean_verdict_is_never_reassurance():
    r = analyze(fixture_bytes("m365_clean_inbox.eml"))
    assert r.level == "no_red_flags_found"
    assert not any(f.category == "provider" for f in r.findings)
    assert any("not evidence it is safe" in x for x in r.to_dict()["limitations"])


def test_only_topmost_verdict_header_is_read():
    # The fixture carries a second, lower X-Forefront-Antispam-Report claiming HPHSH.
    # Headers below the receiving server's stamp were written by the sender.
    r = analyze(fixture_bytes("m365_clean_inbox.eml"))
    assert r.to_dict()["provider_verdict"]["category"] == "NONE"


def test_forged_clean_verdict_cannot_lower_risk():
    base = fixture_bytes("phish_paypal_homoglyph.eml")
    forged = b"X-Forefront-Antispam-Report: SCL:-1;SFV:SKN;CAT:NONE;\n" + base
    assert analyze(forged).level == analyze(base).level == "high_risk"


def test_spoofed_internal_sender():
    r = analyze(fixture_bytes("m365_spoofed_ceo.eml"))
    assert {"provider.microsoft_spoof", "auth.compauth_fail", "auth.spf_fail"} <= ids(r)
    assert r.level == "high_risk"
    assert "own organisation" in next(f for f in r.findings if f.id == "auth.compauth_fail").detail


@pytest.mark.parametrize("cat, fid, sev", [
    ("HPHSH", "provider.microsoft_hphsh", "critical"),
    ("MALW", "provider.microsoft_malw", "critical"),
    ("UIMP", "provider.microsoft_uimp", "high"),
    ("SPM", "provider.microsoft_spm", "medium"),
])
def test_categories(cat, fid, sev):
    r = analyze(make_message(headers={"X-Forefront-Antispam-Report": f"SCL:5;SFV:SPM;CAT:{cat};DIR:INB;"}))
    assert next(f for f in r.findings if f.id == fid).severity.label == sev


def test_high_scl_without_category():
    r = analyze(make_message(headers={"X-Forefront-Antispam-Report": "SCL:6;SFV:SPM;CAT:NONE;"}))
    assert "provider.microsoft_spam_score" in ids(r)


def test_allowlisted_clean_mail_is_only_noted():
    r = analyze(make_message(headers={"X-Forefront-Antispam-Report": "SCL:-1;SFV:SKA;CAT:NONE;"}))
    assert "provider.filter_skipped" in ids(r)
    assert r.level == "no_red_flags_found"


# --- Microsoft-specific senders and headers-only input -----------------------------------

def test_onmicrosoft_sender_and_headers_only():
    r = analyze(fixture_bytes("m365_headers_only.txt"))
    d = r.to_dict()
    assert d["message"]["source"] == "headers_only"
    assert {"sender.default_tenant_domain", "sender.impersonates_recipient_org"} <= ids(r)
    assert not any(i.startswith("lookalike.") for i in ids(r))
    assert any("Only the message headers" in x for x in d["limitations"])


def test_teams_display_name_from_outside_microsoft():
    r = analyze(make_message(from_="Microsoft Teams <notify@teams-alerts.example>"))
    assert "sender.brand_impersonation" in ids(r)


# --- Outlook .msg files -------------------------------------------------------------------

PHISH_HEADERS = (
    "Received: from mail.example by AM0PR01MB1234.eurprd01.prod.outlook.com; Thu, 17 Dec 2026 02:00:00 +0000\r\n"
    "Authentication-Results: spf=pass smtp.mailfrom=paypa1-secure.com;dmarc=none action=none "
    "header.from=paypa1-secure.com;compauth=fail reason=001\r\n"
    "From: \"PayPal\" <noreply@paypa1-secure.com>\r\n"
    "To: reader@contoso.co.nz\r\n"
    "Subject: Your account has been limited\r\n"
    "Content-Type: multipart/alternative; boundary=\"orig\"\r\n"
    "MIME-Version: 1.0\r\n"
)


def test_msg_with_headers_matches_eml_analysis():
    msg = make_msg(
        transport_headers=PHISH_HEADERS,
        body="Verify now: https://www.paypal.com/signin",
        html=b'<html><body><a href="https://paypal.com.account-verify.xyz/">https://www.paypal.com/signin</a></body></html>',
        attachments=[("invoice.pdf.exe", b"MZ\x90\x00", "application/octet-stream")],
    )
    r = analyze(msg)
    d = r.to_dict()
    assert d["message"]["source"] == "outlook_msg"
    assert d["message"]["from"] == "noreply@paypa1-secure.com"
    assert {"lookalike.homoglyph", "links.text_mismatch", "auth.compauth_fail",
            "attachments.double_extension", "attachments.executable"} <= ids(r)
    assert r.level == "high_risk"


def test_msg_large_attachment_uses_regular_sectors():
    big = b"%PDF-1.7\n" + b"0" * 20_000
    r = analyze(make_msg(transport_headers="From: a@b.example\r\n", body="hi",
                         attachments=[("big.pdf", big, "application/pdf")]))
    att = r.to_dict()["message"]["attachments"][0]
    assert att["filename"] == "big.pdf" and att["size"] == len(big)


def test_msg_without_headers():
    r = analyze(make_msg(subject="Draft", sender_name="Me", body="draft text"))
    d = r.to_dict()
    assert d["message"]["source"] == "outlook_msg_no_headers"
    assert "sender.not_recorded" in ids(r)
    assert r.level == "no_red_flags_found"


def test_msg_without_headers_uses_outlook_sender_fields():
    r = analyze(make_msg(subject="Hi", sender_name="PayPal", sender_email="x@paypa1.com", body="b"))
    assert r.to_dict()["message"]["from"] == "x@paypa1.com"
    assert "lookalike.homoglyph" in ids(r)


def test_corrupt_msg_does_not_crash():
    data = bytearray(make_msg(transport_headers="From: a@b.example\r\n", body="hi"))
    data[0x30:0x34] = b"\xff\xff\xff\x7f"  # first directory sector out of range
    with pytest.raises(MsgError):
        msg_to_mime(bytes(data))
    r = analyze(bytes(data))
    assert r.to_dict()["message"]["source"] == "outlook_msg_unreadable"


def test_fuzzed_msg_never_crashes():
    rng = random.Random(99)
    base = make_msg(transport_headers=PHISH_HEADERS, body="body", html=b"<p>x</p>",
                    attachments=[("a.zip", b"PK\x03\x04junk", "application/zip")])
    for _ in range(400):
        data = bytearray(base)
        for _ in range(rng.randint(1, 30)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        analyze(bytes(data)).to_text()


# --- Bodies as the Microsoft 365 connector returns them ------------------------------------

BANNER = ('<table><tr><td style="visibility:visible!important;display:revert!important">'
          "You don't often get email from someone@vendor.example. "
          '<a href="https://aka.ms/LearnAboutSenderIdentification" style="opacity:revert!important">'
          "Learn why this is important</a></td></tr></table>")


def test_first_contact_tip_is_a_fact_not_a_risk():
    r = analyze(make_message(text=None, html=BANNER + "<p>Hello</p>"))
    assert "provider.microsoft_first_contact" in ids(r)
    assert r.level == "no_red_flags_found"


def test_outlook_banner_styles_are_visible():
    r = analyze(make_message(text=None, html=BANNER))
    assert "often get email" in r.email.visible_text


def test_preheader_whitespace_padding_is_not_hidden_text():
    # Modern newsletters pad the preheader with hundreds of spaces and zero-width joiners.
    html = ('<div style="display:none">Your weekly summary</div>'
            '<div style="display:none;max-height:0;overflow:hidden">' + " \u200c\u00a0" * 300 + "</div><p>Hi</p>")
    assert "content.hidden_text" not in ids(analyze(make_message(text=None, html=html)))
