"""Find every URL in a message and unwrap known redirectors. Never fetches anything."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, unquote, urlsplit

from .domains import host_matches, normalise_host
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


def split_url(url: str):
    """urlsplit that tolerates scheme-less 'www.' URLs and never raises."""
    url = url.strip()
    if url.lower().startswith("www."):
        url = "http://" + url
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


def collect(email: ParsedEmail) -> list[FoundUrl]:
    found: list[FoundUrl] = []
    seen: set[tuple[str, str]] = set()

    def add(url: str, source: str, text: str = "") -> None:
        url = url.strip()
        key = (url, text)
        if not url or key in seen:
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
    return found
