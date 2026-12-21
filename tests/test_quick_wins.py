"""Own-domain look-alikes, fake replies, image-only and callback scams, sender history."""

import time

import pytest

from phishcheck import Options, analyze
from phishcheck.analyzers.lookalike import check_own_domain
from phishcheck.cli import main

from conftest import fixture_bytes, ids, make_message

RECEIVED = "from mail.sender.example ([192.0.2.1]) by mx.google.com with ESMTPS; Thu, 17 Dec 2026 01:00:00 +0000"


# --- Look-alikes of the recipient's own domain ------------------------------------------

@pytest.mark.parametrize("host, expected", [
    ("contoso.co.nz", None),
    ("mail.contoso.co.nz", None),
    ("bigcorp.co.nz", None),
    ("contoso-payments.com", None),  # a name inside another domain isn't enough on its own
    ("contos0.co.nz", "lookalike.own_domain"),
    ("c0ntoso-nz.com", "lookalike.own_domain"),
    ("contosso.co.nz", "lookalike.own_domain"),
    ("contoso.co.nz.verify.top", "lookalike.own_domain"),
    ("contoso.com", "lookalike.own_domain_other_tld"),
])
def test_check_own_domain(host, expected):
    hit = check_own_domain(host, "contoso.co.nz")
    assert (hit[0] if hit else None) == expected


def test_personal_domain_made_of_a_common_word():
    # One letter off, but under a different ending: a different organisation.
    assert check_own_domain("watsons.co.nz", "watson.geek.nz") is None
    assert check_own_domain("wats0n.geek.nz", "watson.geek.nz")[0] == "lookalike.own_domain"


def test_lookalike_of_own_domain_in_sender_and_links():
    raw = make_message(
        from_="Accounts <accounts@contosso.co.nz>",
        headers={"Delivered-To": "pat@contoso.co.nz"},
        text=None, html='<a href="https://portal.contos0.co.nz/login">Open the invoice portal</a>',
    )
    r = analyze(raw)
    found = [f for f in r.findings if f.id == "lookalike.own_domain"]
    assert {f.evidence["role"] for f in found} == {"sender", "link"}
    assert all(f.severity.label == "high" for f in found)
    assert "your own domain" in found[0].title


def test_mail_from_your_own_domain_is_fine():
    r = analyze(make_message(from_="Pat <pat@contoso.co.nz>", headers={"Delivered-To": "sam@contoso.co.nz"}))
    assert not any(i.startswith("lookalike.") for i in ids(r))


def test_webmail_recipients_have_no_own_domain():
    r = analyze(make_message(from_="a@gmai1.com", headers={"Delivered-To": "me@gmail.com"}))
    assert "lookalike.own_domain" not in ids(r)


# --- Fake replies -------------------------------------------------------------------------

@pytest.mark.parametrize("subject", ["RE: Invoice 4471", "Re: payment", "AW: Rechnung", "RE[2]: quote", "回复: 发票"])
def test_reply_without_reply_headers(subject):
    r = analyze(make_message(subject=subject, headers={"Received": RECEIVED}))
    assert "content.fake_reply" in ids(r)


def test_real_reply_is_fine():
    r = analyze(make_message(subject="RE: Invoice 4471",
                             headers={"Received": RECEIVED, "In-Reply-To": "<abc@contoso.co.nz>"}))
    assert "content.fake_reply" not in ids(r)


def test_fake_reply_needs_real_headers():
    # Without delivery headers (pasted text, connector JSON) we can't tell.
    assert "content.fake_reply" not in ids(analyze(make_message(subject="RE: Invoice")))
    assert "content.fake_reply" not in ids(analyze(make_message(subject="RE: Invoice", headers={"Received": RECEIVED}),
                                                   source="connector"))


@pytest.mark.parametrize("subject", ["Regarding your order", "Reminder: meeting", "Request for quote"])
def test_words_starting_with_re_are_not_replies(subject):
    assert "content.fake_reply" not in ids(analyze(make_message(subject=subject, headers={"Received": RECEIVED})))


# --- Image-only (QR) and callback scams ---------------------------------------------------

def test_image_only_email():
    r = analyze(make_message(text=None, html='<img src="https://cdn.example/qr.png" width="300">'))
    assert "content.image_only" in ids(r)


def test_tracking_pixel_and_text_is_not_image_only():
    html = '<p>Your weekly summary is ready, with three new messages.</p><img src="https://t.example/p.gif" width="1" height="1">'
    assert "content.image_only" not in ids(analyze(make_message(text=None, html=html)))
    assert "content.image_only" not in ids(analyze(fixture_bytes("legit_newsletter.eml")))


@pytest.mark.parametrize("text", [
    "Your Norton subscription has been renewed for $399.99. To cancel, call +1 (888) 555-0142 within 24 hours.",
    "PayPal: an unauthorized charge of USD 649.00 was made. If you did not authorize this, call 1-808-555-0199 for a refund.",
])
def test_callback_lures(text):
    r = analyze(make_message(subject="Order confirmation", text=text))
    assert "content.callback_lure" in ids(r)


@pytest.mark.parametrize("text", [
    "Thanks for your order of $45.00. Questions? Call us on 0800 40 40 40.",  # no cancel/refund prompt
    "To cancel your subscription, visit your account settings.",  # no phone or amount
    "Your refund of $20 has been processed. Order 2026-12-18-0042.",  # no number to call
])
def test_ordinary_receipts_are_not_callback_lures(text):
    assert "content.callback_lure" not in ids(analyze(make_message(text=text)))


def test_phone_pattern_is_fast_on_hostile_input():
    text = "call cancel $1 " + "1 " * 200_000
    start = time.monotonic()
    analyze(make_message(text=text))
    assert time.monotonic() - start < 5


# --- Sender history -------------------------------------------------------------------------

def test_first_contact():
    r = analyze(make_message(from_="Kiwibank <alerts@kiwibank.co.nz>"), Options(sender_history=0))
    f = next(f for f in r.findings if f.id == "sender.first_contact")
    assert f.severity.label == "low" and f.evidence["domain"] == "kiwibank.co.nz"


def test_known_contact_never_lowers_risk():
    base = fixture_bytes("phish_paypal_homoglyph.eml")
    known = analyze(base, Options(sender_history=7))
    assert "sender.known_contact" in ids(known)
    assert known.score == analyze(base).score


def test_history_unknown_by_default():
    r = analyze(make_message())
    assert not {"sender.first_contact", "sender.known_contact"} & ids(r)


def test_cli_sender_history(tmp_path, capsys):
    f = tmp_path / "m.eml"
    f.write_bytes(make_message())
    assert main(["--sender-history", "0", str(f)]) == 0
    assert "never had email" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["--sender-history", "-1", str(f)])


@pytest.mark.parametrize("sender, expected", [
    ("a@mail.example.co.nz", "example.co.nz"),
    ("a@xn--pypal-4ve.com", "xn--pypal-4ve.com"),
    ("a@pаypal.com", "xn--pypal-4ve.com"),  # Cyrillic а (raw UTF-8), shown in its ASCII form
])
def test_sender_domain_is_safe_for_searching(sender, expected):
    raw = f"From: {sender}\nSubject: s\n\nhi\n".encode()
    assert analyze(raw).to_dict()["message"]["sender_domain"] == expected


def test_encoded_text_inside_the_address_is_flagged():
    raw = b"From: a@=?utf-8?q?p=D0=B0ypal?=.com\nSubject: s\n\nhi\n"
    r = analyze(raw)
    assert "sender.encoded_address" in ids(r)
    assert r.to_dict()["message"]["sender_domain"] == ""


def test_unsearchable_sender_domain_is_blank():
    raw = b'From: "x" <a@evil"OR"in:anywhere>\nSubject: s\n\nhi\n'
    assert analyze(raw).to_dict()["message"]["sender_domain"] == ""


def test_raw_utf8_headers_are_read_as_text():
    # Cyrillic letters sent as raw UTF-8 (not encoded-words) must still be seen.
    raw = "From: Pаypal Billing <billing@pаypal.com>\nSubject: Аccount limited\n\nhi\n".encode()
    r = analyze(raw)
    assert r.email.sender.display_name == "Pаypal Billing"
    assert {"content.mixed_script", "lookalike.homoglyph"} <= ids(r)


def test_mailing_lists_and_outlook_thread_replies_are_not_fake():
    assert "content.fake_reply" not in ids(analyze(make_message(
        subject="Re: [list] topic", headers={"Received": RECEIVED, "List-Id": "<list.example.org>"})))
    # Thread-Index of a reply: 22 bytes plus a 5-byte child block.
    import base64
    reply_index = base64.b64encode(b"\x01" * 27).decode()
    assert "content.fake_reply" not in ids(analyze(make_message(
        subject="RE: quote", headers={"Received": RECEIVED, "Thread-Index": reply_index})))
    new_index = base64.b64encode(b"\x01" * 22).decode()
    assert "content.fake_reply" in ids(analyze(make_message(
        subject="RE: quote", headers={"Received": RECEIVED, "Thread-Index": new_index})))


def test_callback_parts_must_be_close_together():
    text = ("Call 0800 123 4567 about anything. " + "Lorem ipsum dolor sit amet. " * 60
            + "Remember to renew your membership. Prices from $10.")
    assert "content.callback_lure" not in ids(analyze(make_message(text=text)))


def test_yahoo_style_list_headers_count_as_list_mail():
    assert "content.fake_reply" not in ids(analyze(make_message(
        subject="Re: [group] topic", headers={"Received": RECEIVED, "Mailing-List": "list group@yahoogroups.com"})))


def test_callback_lure_from_fake_brand_sender_is_high():
    raw = make_message(from_="Norton Billing <billing.desk.4471@gmail.com>",
                       text="Your Norton subscription renewed for $399.99. To cancel, call +1 (888) 555-0142.")
    r = analyze(raw)
    assert next(f for f in r.findings if f.id == "content.callback_lure").severity.label == "high"
    assert r.level == "high_risk"


def test_program_disguised_as_document_inside_zip_is_critical():
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Invoice_December.pdf.exe", b"MZ")
    r = analyze(make_message(attachments=[("Invoice.zip", buf.getvalue(), "application/zip")]))
    f = next(f for f in r.findings if f.id == "attachments.archive_contains_risky")
    assert f.severity.label == "critical" and r.level == "high_risk"


def test_display_name_showing_a_brand_address_is_high():
    raw = b"From: =?utf-8?b?QU5aIEJhbmsgPGFsZXJ0c0BhbnouY28ubno+?= <alerts@anz-alerts-nz.info>\nSubject: s\n\nhi\n"
    r = analyze(raw)
    f = next(f for f in r.findings if f.id == "sender.brand_impersonation")
    assert f.severity.label == "high" and "free personal" not in f.detail
    assert r.level == "high_risk"


# --- Requests for money and credentials (second review) -----------------------------------

def test_ceo_gift_card_fraud_from_webmail():
    raw = make_message(from_="Sarah Chen (CEO) <sarah.chen.office@gmail.com>",
                       text="Are you at your desk? I need you to buy six Apple gift cards for a client today. "
                            "Keep this between us for now.")
    r = analyze(raw)
    assert {"sender.exec_from_webmail", "content.money_request", "content.secrecy", "content.bec_pattern"} <= ids(r)
    assert r.level == "high_risk"


@pytest.mark.parametrize("text", [
    "Please confirm your card number and CVV to keep your account open.",
    "Reply with your online banking password so we can verify you.",
])
def test_credential_requests(text):
    r = analyze(make_message(text=text))
    assert "content.credential_request" in ids(r) and r.level != "no_red_flags_found"


@pytest.mark.parametrize("text", [
    "Never share your password or one-time codes with anyone, including us.",
    "Your security code is 482913. Enter the security code to finish signing in.",
    "Enter your one-time code on the sign-in page.",
    "We will never ask you to confirm your card number by email.",
])
def test_advice_and_sign_in_codes_are_not_credential_requests(text):
    assert "content.credential_request" not in ids(analyze(make_message(text=text)))


def test_payroll_newsletter_is_not_bec():
    # A gift-card mention from an ordinary company address isn't the fraud pattern.
    r = analyze(make_message(from_="Payroll Team <payroll@company.example>",
                             text="Reminder: the staff gift card scheme closes Friday."))
    assert "content.bec_pattern" not in ids(r)


def test_forms_for_payment_details_are_high():
    raw = make_message(text=None, html='<p>Our remittance details changed. Please update your details here: '
                                       '<a href="https://docs.google.com/forms/d/e/1FAIp/viewform">Update details</a></p>')
    f = next(f for f in analyze(raw).findings if f.id == "links.free_hosting")
    assert f.severity.label == "high"


def test_corroborated_high_finding_is_high_risk():
    raw = make_message(from_="Microsoft 365 <alerts@m365-notices.example>", text=None,
                       html='<a href="https://login.microsoftonline.com.auth-keep.app/">Sign in</a>')
    assert analyze(raw).level == "high_risk"
