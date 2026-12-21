"""Find every URL in a message and unwrap known redirectors. Never fetches anything."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

from .domains import host_matches, is_link_wrapper, normalise_host
from .attachment_content import attachment_links
from .parse import ParsedEmail

_TEXT_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.I)
_DOMAIN_IN_TEXT = re.compile(
    r"^(?:https?://)?(?:[a-z0-9\u00a1-\uffff-]+\.)+[a-z\u00a1-\uffff]{2,63}(?:[/:?#].*)?$", re.I
)
_TRAILING_PUNCT = ".,;:!?'\")]>"

# Redirectors whose target is in a known query parameter.
_UNWRAP_PARAMS = (
    ("safelinks.protection.outlook.com", "url"),
    ("google.com", "q"),
    ("google.com", "url"),
    ("facebook.com", "u"),
    ("l.facebook.com", "u"),
    ("youtube.com", "q"),
    ("linkedin.com", "url"),
    ("slack-redir.net", "url"),
)


@dataclass
class FoundUrl:
    url: str
    source: str  # "html", "text", "form"
    text: str = ""
    hops: list[str] = field(default_factory=list)  # url, then each unwrapped target

    @property
    def final(self) -> str:
        return self.hops[-1] if self.hops else self.url


def normalise_url(url: str) -> str:
    """Read a URL the way a browser does.

    Browsers drop tabs and newlines anywhere in a URL and treat '\\' as '/' in web
    addresses; Python's urlsplit does neither, so without this an attacker could show the
    analyzer one host and send the browser to another.
    """
    url = re.sub(r"[\t\r\n]", "", url.strip())
    if url.lower().startswith("www."):
        url = "http://" + url
    if re.match(r"^(https?:|//)", url, re.I):
        url = url.replace("\\", "/")
    return url


def split_url(url: str):
    """urlsplit on the browser's reading of the URL; never raises."""
    url = normalise_url(url)
    try:
        return urlsplit(url)
    except ValueError:
        return urlsplit("")


def host_of(url: str) -> str:
    parts = split_url(url)
    try:
        host = parts.hostname or ""
    except ValueError:
        host = ""
    return normalise_host(host)


def unwrap(url: str, max_hops: int = 5) -> list[str]:
    """Return [url, target, target-of-target, ...] following redirect parameters."""
    hops = [url]
    for _ in range(max_hops):
        parts = split_url(hops[-1])
        host = normalise_host(parts.hostname or "") if parts.netloc else ""
        query = parse_qs(parts.query)
        target = None
        for wrapper, param in _UNWRAP_PARAMS:
            if host_matches(host, wrapper) and param in query:
                target = query[param][0]
                break
        if target is None:
            # Generic open-redirect pattern: any parameter whose value is a full URL.
            for values in query.values():
                v = unquote(values[0])
                if v.lower().startswith(("http://", "https://")):
                    target = v
                    break
        if not target or target in hops:
            break
        hops.append(target)
    return hops


def looks_like_url_text(text: str) -> bool:
    text = text.strip().rstrip(_TRAILING_PUNCT)
    return bool(text) and " " not in text and bool(_DOMAIN_IN_TEXT.match(text))


# Most URLs examined per message. Real mail has dozens; this bounds the work an attacker
# can force, and exceeding it is itself reported.
MAX_URLS = 500


def is_known_redirector(host: str) -> bool:
    """Link wrappers and redirectors whose destination we can (try to) unwrap."""
    return is_link_wrapper(host) or any(host_matches(host, w) for w, _ in _UNWRAP_PARAMS)


def collect(email: ParsedEmail) -> tuple[list[FoundUrl], bool]:
    """Every URL in the message (up to MAX_URLS), and whether there were more."""
    found: list[FoundUrl] = []
    seen: set[tuple[str, str]] = set()
    truncated = False

    def add(url: str, source: str, text: str = "") -> None:
        nonlocal truncated
        url = url.strip()
        key = (url, text)
        if not url or key in seen:
            return
        if len(found) >= MAX_URLS:
            truncated = True
            return
        seen.add(key)
        found.append(FoundUrl(url=url, source=source, text=text, hops=unwrap(url)))

    for link in email.html.links:
        add(link.href, "html", link.text)
    for form in email.html.forms:
        if form.action:
            add(form.action, "form")
    for body in (email.text_body, email.html.visible_text, email.html.hidden_text):
        for m in _TEXT_URL.finditer(body or ""):
            add(m.group(0).rstrip(_TRAILING_PUNCT), "text")
    # Links inside HTML, SVG and PDF attachments get the same checks.
    for item in attachment_links(email):
        for href, text in item.links:
            add(href, "attachment", text)
    return found, truncated
