import pytest

from phishcheck import analyze
from phishcheck.urls import unwrap

from conftest import ids, make_message


def html_msg(body: str, **kw) -> bytes:
    return make_message(text=None, html=f"<html><body>{body}</body></html>", **kw)


@pytest.mark.parametrize(
    "body, finding",
    [
        ('<a href="http://203.0.113.9/login">Log in</a>', "links.ip_host"),
        ('<a href="http://3232235777/x">Log in</a>', "links.ip_host"),
        ('<a href="https://www.bank.example@evil.example/">Log in</a>', "links.userinfo"),
        ('<a href="javascript:alert(1)">Open</a>', "links.dangerous_scheme"),
        ('<a href="data:text/html;base64,PHNjcmlwdD4=">Open</a>', "links.dangerous_scheme"),
        ('<a href="https://bit.ly/3xyz">Track parcel</a>', "links.shortener"),
        ('<a href="https://login-portal.pages.dev/">Sign in</a>', "links.free_hosting"),
        ('<a href="https://evil.example/">https://www.anz.co.nz/login</a>', "links.text_mismatch"),
        ('<a href="https://evil.example/">www.anz.co.nz</a>', "links.text_mismatch"),
        ('<a href="https://parcel-redelivery.top/">Reschedule</a>', "links.risky_tld"),
        ('<form action="https://evil.example/collect"><input type="password" name="p"></form>', "links.password_form"),
        ('<form action="https://evil.example/collect"><input name="card"></form>', "links.form"),
        ('<meta http-equiv="refresh" content="0;url=https://evil.example">', "links.meta_refresh"),
    ],
)
def test_link_findings(body, finding):
    assert finding in ids(analyze(html_msg(body)))


def test_matching_link_text_is_fine():
    r = analyze(html_msg('<a href="https://www.anz.co.nz/personal">www.anz.co.nz</a>'))
    assert "links.text_mismatch" not in ids(r)


def test_ordinary_link_text_is_fine():
    r = analyze(html_msg('<a href="https://news.example/story">Read more</a>'))
    assert r.level == "no_red_flags_found"


def test_tracking_wrapper_mismatch_is_low():
    r = analyze(html_msg('<a href="https://u123.ct.sendgrid.net/ls/click?upn=abc">www.shop.example</a>'))
    assert "links.wrapped_mismatch" in ids(r)
    assert "links.text_mismatch" not in ids(r)


def test_safelinks_are_unwrapped_and_checked():
    href = ("https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpaypal.com.verify-acct.top%2Flogin"
            "&data=05%7C01&reserved=0")
    r = analyze(html_msg(f'<a href="{href}">https://www.paypal.com</a>'))
    assert "links.text_mismatch" in ids(r)
    assert "lookalike.brand_domain_embedded" in ids(r)


def test_open_redirect_is_reported():
    href = "https://trusted.example/redirect?next=https://evil.example/login"
    assert unwrap(href)[-1] == "https://evil.example/login"
    assert "links.redirect" in ids(analyze(html_msg(f'<a href="{href}">Continue</a>')))


def test_plain_text_urls_are_checked():
    r = analyze(make_message(text="Pay now at http://198.51.100.7/pay or https://bit.ly/abc"))
    assert {"links.ip_host", "links.shortener"} <= ids(r)


def test_findings_are_grouped_per_type():
    body = "".join(f'<a href="https://bit.ly/{i}">x</a>' for i in range(10))
    f = [f for f in analyze(html_msg(body)).findings if f.id == "links.shortener"]
    assert len(f) == 1 and f[0].evidence["count"] == 10 and len(f[0].evidence["examples"]) == 5


@pytest.mark.parametrize(
    "href",
    [
        "https://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi.ipfs.dweb.link/login.html",
        "https://ipfs.io/ipfs/QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco/index.html",
        "https://pub-1234567890abcdef.r2.dev/office/login.html",
        "https://some-gateway.example/ipfs/QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco",
    ],
)
def test_high_abuse_hosting(href):
    r = analyze(html_msg(f'<a href="{href}">View document</a>'))
    assert "links.high_abuse_hosting" in ids(r)
    assert r.level != "no_red_flags_found"


def test_common_content_platforms_are_low():
    r = analyze(html_msg('<a href="https://someone.github.io/project">Project page</a>'))
    f = next(f for f in r.findings if f.id == "links.free_hosting")
    assert f.severity.label == "low"
