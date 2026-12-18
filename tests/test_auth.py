from phishcheck import Options, analyze
from phishcheck.analyzers.auth import parse_authentication_results

from conftest import GOOD_AUTH, ids, make_message


def test_parse_gmail_style_header_with_comments():
    ar = parse_authentication_results(
        "mx.google.com;\r\n dkim=pass header.i=@x.com header.s=s1 header.b=Ab+;\r\n"
        " spf=pass (google.com: domain of a@x.com designates 1.2.3.4 as permitted sender) smtp.mailfrom=a@x.com;\r\n"
        " dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=x.com"
    )
    assert ar.authserv_id == "mx.google.com"
    assert [r.method for r in ar.results] == ["dkim", "spf", "dmarc"]
    assert ar.get("dmarc")[0].props["header.from"] == "x.com"
    assert "p=REJECT" in ar.get("dmarc")[0].comment


def test_nested_comments_do_not_break_parsing():
    ar = parse_authentication_results("mx.example; spf=fail (outer (inner; with semicolon-ish) text) smtp.mailfrom=a@b.c")
    assert ar.get("spf")[0].result == "fail"


def test_dmarc_fail_is_high():
    r = analyze(make_message(from_="Bank <alerts@bank.example>",
                             auth="mx.google.com; spf=fail smtp.mailfrom=x@evil.example; dkim=none; dmarc=fail (p=REJECT) header.from=bank.example"))
    assert {"auth.dmarc_fail", "auth.spf_fail"} <= ids(r)
    assert r.level in ("suspicious", "high_risk")


def test_dmarc_pass_is_informational_only():
    r = analyze(make_message(auth=GOOD_AUTH))
    assert "auth.dmarc_pass" in ids(r)
    assert r.score == 0


def test_missing_auth_is_noted_as_limitation_not_risk():
    r = analyze(make_message())
    assert "auth.missing" in ids(r)
    assert r.level == "no_red_flags_found"
    assert any("not checked" in x for x in r.to_dict()["limitations"])


def test_trusted_authserv_option_ignores_others():
    raw = make_message(auth="attacker.example; dmarc=pass header.from={d}")
    r = analyze(raw, Options(trusted_authserv_ids=("mx.google.com",)))
    assert "auth.missing" in ids(r)


def test_unaligned_pass_without_dmarc():
    r = analyze(make_message(from_="Billing <billing@company.example>",
                             auth="mx.example; spf=pass smtp.mailfrom=bounce@mailer.other.example; dkim=pass header.d=other.example"))
    assert "auth.unaligned" in ids(r)


def test_header_from_mismatch():
    r = analyze(make_message(from_="a@shown.example", auth="mx.example; dmarc=pass header.from=other.example"))
    assert "auth.header_from_mismatch" in ids(r)
