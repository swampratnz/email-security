"""End-to-end expectations on realistic (synthetic) messages."""

import pytest

from phishcheck import analyze

from conftest import fixture_bytes, ids


@pytest.mark.parametrize(
    "name, level, must_include",
    [
        ("legit_newsletter.eml", "no_red_flags_found", {"auth.dmarc_pass"}),
        ("legit_personal.eml", "no_red_flags_found", {"auth.dmarc_pass"}),
        ("gmail_show_original.txt", "no_red_flags_found", {"auth.dmarc_pass"}),
        ("bec_reply_to.eml", "high_risk", {"sender.reply_to_mismatch", "content.bec_pattern"}),
        ("phish_paypal_homoglyph.eml", "high_risk", {"links.text_mismatch", "lookalike.homoglyph", "lookalike.brand_domain_embedded"}),
        ("injection_hidden.eml", "high_risk", {"content.ai_instructions_hidden"}),
        ("malformed.eml", "suspicious", {"sender.missing"}),
    ],
)
def test_fixture_verdicts(name, level, must_include):
    report = analyze(fixture_bytes(name))
    assert report.level == level, report.to_text()
    assert must_include <= ids(report), ids(report)


def test_forged_lower_auth_header_is_ignored():
    # The phish carries a second, attacker-written Authentication-Results claiming PayPal
    # DMARC pass. Only the topmost (receiving server's) header may be trusted.
    report = analyze(fixture_bytes("phish_paypal_homoglyph.eml"))
    assert report.to_dict()["authentication"]["dmarc"] == "none"
    assert "auth.dmarc_pass" not in ids(report)


def test_show_original_preamble_is_stripped():
    report = analyze(fixture_bytes("gmail_show_original.txt"))
    assert report.to_dict()["message"]["from"] == "sam.friend@gmail.com"
    assert report.to_dict()["authentication"]["authserv_id"] == "mx.google.com"


def test_no_verdict_is_ever_called_safe():
    for name in ("legit_newsletter.eml", "legit_personal.eml"):
        d = analyze(fixture_bytes(name)).to_dict()
        assert "safe" not in d["verdict"]["label"].lower()
        assert any("not proof" in x for x in d["limitations"])
