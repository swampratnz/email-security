import pytest

from phishcheck import analyze
from phishcheck.analyzers.lookalike import check_host
from phishcheck.domains import edit_distance, registrable_domain, skeleton, to_unicode

from conftest import GOOD_AUTH, ids, make_message


@pytest.mark.parametrize(
    "host, expected",
    [
        ("paypal.com", None),
        ("www.paypal.com", None),
        ("ird.govt.nz", None),
        ("example.com", None),
        ("pineapple.co.nz", None),
        ("abode.com", None),
        ("paypa1.com", "lookalike.homoglyph"),
        ("paypa1-secure.com", "lookalike.homoglyph"),
        ("rnicrosoft.com", "lookalike.homoglyph"),
        ("amaz0n.co.nz", "lookalike.homoglyph"),
        ("gooogle.com", "lookalike.typosquat"),
        ("kiwlbank.co.nz", "lookalike.typosquat"),
        ("paypal.com.secure-login.io", "lookalike.brand_domain_embedded"),
        ("kiwibank.co.nz.verify.top", "lookalike.brand_domain_embedded"),
        ("secure-amazon-billing.net", "lookalike.brand_in_domain"),
        ("linkedin.com.au", "lookalike.brand_other_tld"),
        # Cyrillic 'а' in paypal
        ("xn--pypal-4ve.com", "lookalike.mixed_script"),
    ],
)
def test_check_host(host, expected):
    hit = check_host(host)
    assert (hit[0] if hit else None) == expected


def test_domain_helpers():
    assert registrable_domain("mail.example.co.nz") == "example.co.nz"
    assert registrable_domain("a.b.example.com") == "example.com"
    assert to_unicode("xn--pypal-4ve.com") == "pаypal.com"
    assert skeleton("pаypa1") == "paypal"
    assert edit_distance("paypal", "paypla") == 1
    assert edit_distance("paypal", "pay") > 1


def test_display_name_with_other_address():
    r = analyze(make_message(from_='"support@paypal.com" <x@evil.example>'))
    assert "sender.display_name_address" in ids(r)


def test_brand_name_from_free_mail_is_high():
    r = analyze(make_message(from_="Microsoft Support <ms.helpdesk.team@gmail.com>"))
    f = next(f for f in r.findings if f.id == "sender.brand_impersonation")
    assert f.severity.label == "high"


def test_brand_name_from_brand_domain_is_fine():
    r = analyze(make_message(from_="PayPal <service@paypal.com>", auth=GOOD_AUTH))
    assert "sender.brand_impersonation" not in ids(r)
    assert r.level == "no_red_flags_found"


@pytest.mark.parametrize("name", ["Chase Smith", "Apple Valley Dental", "Spark Plugs Ltd", "Zoom Café"])
def test_common_words_are_not_brands(name):
    r = analyze(make_message(from_=f"{name} <hello@someone.example>"))
    assert "sender.brand_impersonation" not in ids(r)


def test_reply_to_free_mail_from_company_is_high():
    r = analyze(make_message(from_="ceo@company.example", reply_to="ceo.company@gmail.com"))
    f = next(f for f in r.findings if f.id == "sender.reply_to_mismatch")
    assert f.severity.label == "high"


def test_reply_to_same_org_is_fine():
    r = analyze(make_message(from_="news@mail.company.example", reply_to="support@company.example"))
    assert "sender.reply_to_mismatch" not in ids(r)


def test_lookalike_sender_domain():
    r = analyze(make_message(from_="Kiwibank <alerts@kiwibank-secure.co.nz>"))
    assert "lookalike.brand_in_domain" in ids(r)
    f = next(f for f in r.findings if f.id == "lookalike.brand_in_domain")
    assert f.severity.label == "high"  # escalated because it's the sender


@pytest.mark.parametrize(
    "from_, flagged",
    [
        ("monkey.org Server <admin@unrelated.example>", True),
        ("cPanel on monkey.org <x@unrelated.example>", True),
        ("Monkey Mail Center <x@unrelated.example>", True),
        ("jose@monkey.org <x@unrelated.example>", True),
        ("IT Helpdesk <helpdesk@monkey.org>", False),  # really from the org
        ("Monkeyshines Toys <hi@toys.example>", False),  # not the whole word
        ("Alex <alex@unrelated.example>", False),
    ],
)
def test_impersonates_recipient_org(from_, flagged):
    raw = make_message(from_=from_, headers={"Delivered-To": "jose@monkey.org"})
    assert ("sender.impersonates_recipient_org" in ids(analyze(raw))) == flagged


def test_recipient_on_free_mail_is_not_an_org():
    raw = make_message(from_="Gmail Team <x@unrelated.example>", headers={"Delivered-To": "someone@gmail.com"})
    assert "sender.impersonates_recipient_org" not in ids(analyze(raw))


@pytest.mark.parametrize("host", ["nypost.com", "netwindows.org", "stark.com"])
def test_known_false_positives_stay_fixed(host):
    assert check_host(host) is None


@pytest.mark.parametrize("host", ["paypai.com", "amazom.com", "googie.com", "paypall.com"])
def test_short_brand_typos_still_caught(host):
    assert check_host(host)[0] == "lookalike.typosquat"


@pytest.mark.parametrize(
    "header",
    [
        "service@paypal.com <x@evil.example>",
        '"service@paypal.com" <x@evil.example>',
        "PayPal service@paypal.com <x@evil.example>",
    ],
)
def test_angle_address_is_the_sender(header):
    # Mail apps show and reply to the angle-bracket address; so must we.
    r = analyze(make_message(from_=header))
    assert r.to_dict()["message"]["from"] == "x@evil.example"
    assert "sender.display_name_address" in ids(r)
