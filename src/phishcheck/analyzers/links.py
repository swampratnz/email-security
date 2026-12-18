"""Links that hide where they go, or go somewhere risky. Nothing is ever fetched."""

from __future__ import annotations

from collections import defaultdict

from ..domains import (
    host_matches,
    has_risky_tld,
    is_free_hosting,
    is_high_abuse_hosting,
    is_ip_literal,
    is_link_wrapper,
    is_shortener,
    load_brands,
    registrable_domain,
)
from ..models import Finding, Severity
from ..parse import ParsedEmail
from .. import urls
from . import Context, found_urls

CAT = "links"
_DANGEROUS_SCHEMES = ("javascript", "data", "vbscript", "file")
_IGNORED_SCHEMES = ("mailto", "tel", "sms", "cid", "")
# Free platforms that are also very commonly linked in ordinary mail: lower weight.
_COMMON_CONTENT_HOSTS = ("blogspot.com", "github.io", "docs.google.com", "sites.google.com", "notion.site")

_TEXT = {
    "links.dangerous_scheme": (
        "A link runs code or embeds content instead of opening a web page",
        "Links using javascript:, data: or file: are not used in legitimate email.",
    ),
    "links.userinfo": (
        "A link hides its real destination before an '@' sign",
        "In a web address like 'https://bank.com@evil.example/', everything before '@' is "
        "ignored; the link really goes to the part after it.",
    ),
    "links.ip_host": (
        "A link points to a bare IP address instead of a domain name",
        "Organisations link to their own named domains, not raw server addresses.",
    ),
    "links.text_mismatch": (
        "A link's visible text shows one website but it goes to another",
        "The text you see is not where the link goes. This is the core trick of most "
        "phishing emails.",
    ),
    "links.wrapped_mismatch": (
        "A link shows one website but goes through a tracking service",
        "The link goes via an email-marketing click tracker, so its final destination "
        "can't be confirmed offline. Common in legitimate newsletters.",
    ),
    "links.shortener": (
        "A link uses a URL shortener that hides its destination",
        "Shortened links are rare in official mail from banks and government, because they "
        "hide where you will end up.",
    ),
    "links.free_hosting": (
        "A link goes to a free website or form-hosting service",
        "Anyone can create pages on these services in minutes; they are heavily used to "
        "host fake login pages.",
    ),
    "links.high_abuse_hosting": (
        "A link goes to a decentralised (IPFS) or anonymous storage address",
        "IPFS gateways and public storage buckets let anyone publish a page that is hard to "
        "take down. They have almost no legitimate use in email and are a favourite for fake "
        "login pages.",
    ),
    "links.redirect": (
        "A link passes through a redirect to another website",
        "The link goes through one site and on to another. Attackers use redirects on "
        "trusted sites to disguise the destination.",
    ),
    "links.risky_tld": (
        "A link uses a domain ending commonly abused for phishing",
        "These domain endings are cheap and disproportionately used for malicious sites.",
    ),
    "links.no_tls": (
        "A link uses an unencrypted http:// address",
        "Legitimate login and payment pages always use https://.",
    ),
    "links.form": (
        "The email contains a form that submits data",
        "Legitimate organisations do not ask you to fill in forms inside an email.",
    ),
    "links.password_form": (
        "The email contains a password field",
        "Nobody legitimate asks for a password inside an email.",
    ),
    "links.meta_refresh": (
        "The email tries to automatically redirect to a website",
        "The HTML contains an automatic redirect instruction.",
    ),
}


def analyze(email: ParsedEmail, ctx: Context) -> list[Finding]:
    hits: dict[str, list[dict]] = defaultdict(list)
    severities: dict[str, Severity] = {}

    def hit(fid: str, sev: Severity, **evidence) -> None:
        hits[fid].append(evidence)
        severities[fid] = max(sev, severities.get(fid, Severity.INFO))

    found = found_urls(email, ctx)
    ctx.facts["link_count"] = len(found)

    for u in found:
        parts = urls.split_url(u.url)
        scheme = (parts.scheme or ("http" if u.url.lower().startswith("www.") else "")).lower()
        if scheme in _DANGEROUS_SCHEMES:
            hit("links.dangerous_scheme", Severity.HIGH, url=u.url[:200])
            continue
        if scheme in _IGNORED_SCHEMES or u.url.startswith("#"):
            continue

        for i, hop in enumerate(u.hops):
            hp = urls.split_url(hop)
            host = urls.host_of(hop)
            if not host:
                continue
            if "@" in hp.netloc:
                hit("links.userinfo", Severity.HIGH, url=hop[:200], real_host=host)
            if is_ip_literal(host):
                hit("links.ip_host", Severity.HIGH, url=hop[:200])
            if is_shortener(host):
                hit("links.shortener", Severity.MEDIUM, url=hop[:200])
            if is_high_abuse_hosting(host) or "/ipfs/" in hp.path.lower() or host.endswith(".ipfs.dweb.link"):
                hit("links.high_abuse_hosting", Severity.HIGH, url=hop[:200], host=host)
            elif is_free_hosting(host):
                sev = Severity.LOW if any(host_matches(host, d) for d in _COMMON_CONTENT_HOSTS) else Severity.MEDIUM
                hit("links.free_hosting", sev, url=hop[:200], host=host)
            if has_risky_tld(host):
                hit("links.risky_tld", Severity.LOW, host=host)
            if hp.scheme.lower() == "http" and u.source != "text":
                hit("links.no_tls", Severity.LOW, host=host)
            if i > 0:
                prev = urls.host_of(u.hops[i - 1])
                if not is_link_wrapper(prev) and registrable_domain(prev) != registrable_domain(host):
                    hit("links.redirect", Severity.LOW, via=prev, to=host)

        if u.source == "html" and urls.looks_like_url_text(u.text):
            shown = urls.host_of(u.text if "//" in u.text else "http://" + u.text.lstrip("/"))
            final_host = urls.host_of(u.final)
            if shown and final_host and registrable_domain(shown) != registrable_domain(final_host):
                outer = urls.host_of(u.url)
                if is_link_wrapper(final_host) or (is_link_wrapper(outer) and len(u.hops) == 1):
                    hit("links.wrapped_mismatch", Severity.LOW, shows=shown, via=final_host)
                else:
                    brand = next((b.name for b in load_brands() if b.owns(shown)), None)
                    hit("links.text_mismatch", Severity.HIGH, shows=shown, goes_to=final_host,
                        **({"impersonates": brand} if brand else {}))

    for form in email.html.forms:
        if form.has_password:
            hit("links.password_form", Severity.CRITICAL, action=form.action[:200])
        else:
            hit("links.form", Severity.MEDIUM, action=form.action[:200])
    if email.html.has_meta_refresh:
        hit("links.meta_refresh", Severity.MEDIUM)

    findings = []
    for fid, examples in hits.items():
        title, detail = _TEXT[fid]
        unique = [dict(t) for t in {tuple(sorted(e.items())) for e in examples}]
        unique.sort(key=lambda e: str(e))
        findings.append(
            Finding(fid, CAT, severities[fid], title, detail, {"count": len(unique), "examples": unique[:5]})
        )
    return findings
