"""Domain helpers: registrable domain, IDN handling, confusable skeletons, brand data.

The registrable-domain logic uses a small built-in list of multi-label public suffixes
rather than the full Public Suffix List, to stay dependency-free and offline. It is right
for the common cases (``example.co.nz``, ``example.com.au``) and may be wrong for exotic
suffixes; swapping in the full PSL is a planned improvement.
"""

from __future__ import annotations

import ipaddress
import json
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

# Second-level public suffixes under country TLDs that are common in our users' mail.
_MULTI_LABEL_SUFFIXES = frozenset(
    {
        # New Zealand
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz", "geek.nz",
        "gen.nz", "iwi.nz", "kiwi.nz", "maori.nz", "mil.nz", "health.nz",
        "parliament.nz", "cri.nz",
        # Australia
        "com.au", "net.au", "org.au", "gov.au", "edu.au", "asn.au", "id.au",
        # United Kingdom
        "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk",
        "nhs.uk", "police.uk",
        # Others
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "co.za", "org.za", "gov.za",
        "com.br", "net.br", "gov.br", "co.in", "net.in", "org.in", "gov.in",
        "com.sg", "gov.sg", "co.kr", "go.kr", "com.cn", "net.cn", "gov.cn",
        "com.hk", "gov.hk", "com.tw", "com.mx", "gob.mx", "com.ar", "com.tr",
        "co.id", "go.id", "com.my", "gov.my", "com.ph", "com.vn", "co.th",
        "com.sa", "co.il", "gov.il", "com.ng", "co.ke",
    }
)

# Characters commonly substituted for Latin letters. Not exhaustive: Unicode TR39's
# confusables table is the full version. This covers the Cyrillic and Greek letters
# that phishing domains and display names use in practice.
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j",
    "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t", "у": "y",
    "х": "x", "ѕ": "s", "ԁ": "d", "ԛ": "q", "ԝ": "w", "ӏ": "l", "ɡ": "g",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p",
    "С": "c", "Т": "t", "Х": "x", "І": "i", "Ј": "j", "Ѕ": "s",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ω": "w", "Α": "a", "Β": "b", "Ε": "e", "Ι": "i",
    "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x",
    "Ζ": "z",
    # Latin look-alikes and digits
    "ı": "i", "ł": "l", "ɩ": "i", "0": "o", "1": "l", "|": "l", "!": "i",
}
# Multi-character sequences that render like one letter in many fonts.
_SEQUENCE_CONFUSABLES = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u"))


def normalise_host(host: str) -> str:
    """Lower-case, strip a trailing dot and any port. Returns '' for junk."""
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:  # IPv6 literal
        return host[1 : host.index("]")]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host


def is_ip_literal(host: str) -> bool:
    host = normalise_host(host)
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Integer or hex-encoded IPv4 such as http://3232235777/ or http://0xC0A80001/
    if host.isdigit() and len(host) <= 10:
        return True
    return host.startswith("0x") and all(c in "0123456789abcdef" for c in host[2:]) and len(host) > 2


def to_unicode(host: str) -> str:
    """Decode punycode labels (xn--) to Unicode; leave undecodable labels as they are."""
    labels = []
    for label in normalise_host(host).split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def registrable_domain(host: str) -> str:
    """Best-effort 'organisational' domain: example.co.nz from mail.example.co.nz."""
    host = normalise_host(host)
    if not host or is_ip_literal(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def registrable_label(host: str) -> str:
    """The label just left of the public suffix: 'example' from mail.example.co.nz."""
    return registrable_domain(host).split(".")[0]


def host_matches(host: str, domain: str) -> bool:
    """True if host is domain or a subdomain of it."""
    host, domain = normalise_host(host), normalise_host(domain)
    return host == domain or host.endswith("." + domain)


def scripts_in(text: str) -> set[str]:
    """Return the set of Unicode scripts (approximate, via character names) of letters."""
    scripts = set()
    for ch in text:
        if not ch.isalpha():
            continue
        if ch.isascii():
            scripts.add("LATIN")
            continue
        name = unicodedata.name(ch, "")
        scripts.add(name.split(" ", 1)[0] if name else "UNKNOWN")
    return scripts


def is_mixed_script(text: str) -> bool:
    """Latin mixed with Cyrillic or Greek in one word is the classic homoglyph trick."""
    s = scripts_in(text)
    return "LATIN" in s and bool(s & {"CYRILLIC", "GREEK"})


def skeleton(text: str) -> str:
    """Map look-alike characters to a canonical ASCII form for comparison."""
    text = unicodedata.normalize("NFKC", text)
    out = "".join(_CONFUSABLES.get(ch, ch) for ch in text).lower()
    # Strip accents: 'páypal' -> 'paypal'
    out = "".join(c for c in unicodedata.normalize("NFKD", out) if not unicodedata.combining(c))
    for seq, repl in _SEQUENCE_CONFUSABLES:
        out = out.replace(seq, repl)
    return out


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Damerau-Levenshtein (optimal string alignment) distance, capped at ``limit``+1."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


@dataclass(frozen=True)
class Brand:
    name: str
    domains: tuple[str, ...]
    keywords: tuple[str, ...]

    def owns(self, host: str) -> bool:
        return any(host_matches(host, d) for d in self.domains)


@lru_cache(maxsize=1)
def load_brands() -> tuple[Brand, ...]:
    raw = json.loads(resources.files("phishcheck.data").joinpath("brands.json").read_text("utf-8"))
    return tuple(
        Brand(
            name=b["name"],
            domains=tuple(d.lower() for d in b["domains"]),
            keywords=tuple(k.lower() for k in b.get("keywords", [b["name"]])),
        )
        for b in raw["brands"]
    )


@lru_cache(maxsize=1)
def _domain_lists() -> dict[str, frozenset[str]]:
    raw = json.loads(resources.files("phishcheck.data").joinpath("domains.json").read_text("utf-8"))
    return {k: frozenset(v) for k, v in raw.items() if not k.startswith("_")}


def _in_list(host: str, list_name: str) -> bool:
    host = normalise_host(host)
    return any(host_matches(host, d) for d in _domain_lists()[list_name])


def is_free_mail(host: str) -> bool:
    return _in_list(host, "free_mail")


def is_shortener(host: str) -> bool:
    return _in_list(host, "shorteners")


def is_free_hosting(host: str) -> bool:
    return _in_list(host, "free_hosting")


def is_high_abuse_hosting(host: str) -> bool:
    return _in_list(host, "high_abuse_hosting")


def is_link_wrapper(host: str) -> bool:
    return _in_list(host, "link_wrappers")


def has_risky_tld(host: str) -> bool:
    tld = normalise_host(host).rsplit(".", 1)[-1]
    return tld in _domain_lists()["risky_tlds"]
