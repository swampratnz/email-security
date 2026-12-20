"""Domains made to look like a well-known organisation's.

Covers the sender's domain, the Reply-To domain and every link host. Each host gets at
most one finding: the most serious that applies.
"""

from __future__ import annotations

import re
from functools import lru_cache

from ..domains import (
    edit_distance,
    host_matches,
    is_free_mail,
    is_mixed_script,
    load_brands,
    registrable_domain,
    registrable_label,
    skeleton,
    to_unicode,
)
from ..models import Finding, Severity
from ..parse import ParsedEmail
from .. import urls
from . import Context, found_urls

CAT = "lookalike"

# Brand labels too generic to flag when they merely appear inside another domain.
_GENERIC_TOKENS = frozenset(
    {"chase", "spark", "realme", "norton", "office", "live", "outlook", "one", "windows", "azure", "xbox", "bing"}
)


_WHAT = {
    "lookalike.idn": "uses international characters",
    "lookalike.own_domain": "imitates your own domain",
    "lookalike.own_domain_other_tld": "uses your own domain's name with a different ending",
}
_WHAT_PLURAL = {
    "lookalike.idn": "use international characters",
    "lookalike.own_domain": "imitate your own domain",
    "lookalike.own_domain_other_tld": "use your own domain's name with a different ending",
}
for _fid in ("mixed_script", "homoglyph", "typosquat", "brand_domain_embedded", "brand_other_tld", "brand_in_domain"):
    _WHAT[f"lookalike.{_fid}"] = "imitates a known organisation"
    _WHAT_PLURAL[f"lookalike.{_fid}"] = "imitate a known organisation"


# Letter pairs easily mistaken for each other at a glance.
_SIMILAR_LETTERS = frozenset(
    frozenset(p) for p in ("il", "lj", "ij", "mn", "uv", "vw", "oc", "ce", "ao", "qg", "bh", "nh", "un", "ft", "rn")
    if len(p) == 2
)


@lru_cache(maxsize=1)
def _brand_labels() -> tuple[tuple[str, str], ...]:
    """(brand name, registrable label) for every brand domain."""
    return tuple((b.name, registrable_label(d)) for b in load_brands() for d in b.domains)


@lru_cache(maxsize=4096)
def check_host(host: str) -> tuple[str, Severity, str, dict] | None:
    """Return (finding id, severity, explanation, evidence) or None."""
    if not host or "." not in host:
        return None
    brands = load_brands()
    if any(b.owns(host) for b in brands):
        return None
    # Microsoft 365 tenant addresses (contoso.onmicrosoft.com) are reported by the sender
    # analyzer; they aren't look-alikes of Microsoft.
    if host_matches(host, "onmicrosoft.com"):
        return None

    uni = to_unicode(host)
    reg = registrable_domain(uni)
    label = reg.split(".")[0]

    if "xn--" in host and is_mixed_script(label):
        return (
            "lookalike.mixed_script", Severity.HIGH,
            f"'{uni}' mixes Latin letters with look-alike letters from another alphabet "
            f"(its real form is '{host}').",
            {"host": host, "unicode": uni},
        )

    # Compare the whole label and each hyphen-separated part: 'paypa1-secure' -> 'paypa1'.
    parts = {label, *label.split("-")}
    skels = {p: skeleton(p) for p in parts if p}
    for name, blabel in _brand_labels():
        if len(blabel) < 3:
            continue
        bskel = skeleton(blabel)
        if any(p != blabel and sk == bskel for p, sk in skels.items()):
            return (
                "lookalike.homoglyph", Severity.HIGH,
                f"'{uni}' is made to look like {name}'s domain ('{blabel}') using look-alike "
                "characters.",
                {"host": host, "unicode": uni, "brand": name},
            )

    for name, blabel in _brand_labels():
        if len(blabel) < 6 or label == blabel:
            continue
        limit = 2 if len(blabel) >= 10 else 1
        # For short names, a single swapped letter hits too many real words and sites
        # (nypost vs nzpost), so only count added, dropped or transposed letters.
        if len(blabel) < 7 and len(label) == len(blabel) and sorted(label) != sorted(blabel):
            diffs = [(a, b) for a, b in zip(label, blabel) if a != b]
            if len(diffs) != 1 or frozenset(diffs[0]) not in _SIMILAR_LETTERS:
                continue
        if edit_distance(label, blabel, limit) <= limit:
            return (
                "lookalike.typosquat", Severity.HIGH,
                f"'{uni}' differs from {name}'s domain '{blabel}' by only "
                f"{edit_distance(label, blabel, limit)} character(s).",
                {"host": host, "unicode": uni, "brand": name},
            )

    for b in brands:
        for d in b.domains:
            if label != registrable_label(d) and re.search(r"(^|[.-])" + re.escape(d) + r"[.-]", uni):
                return (
                    "lookalike.brand_domain_embedded", Severity.HIGH,
                    f"'{uni}' starts with or contains {b.name}'s real domain '{d}', but "
                    f"actually belongs to '{reg}'.",
                    {"host": host, "brand": b.name, "registrable_domain": reg},
                )

    tokens = set(re.split(r"[.-]", uni.rsplit(".", 1)[0]))
    tokens |= {skeleton(t) for t in tokens}
    label_skel = skeleton(label)
    for name, blabel in _brand_labels():
        if len(blabel) < 5 or blabel in _GENERIC_TOKENS:
            continue
        if blabel in tokens or (len(blabel) >= 6 and (blabel in label or blabel in label_skel)):
            if label == blabel:
                return (
                    "lookalike.brand_other_tld", Severity.MEDIUM,
                    f"'{reg}' uses {name}'s name but is not one of the domains {name} is "
                    "known to use. It may be legitimate, or registered by someone else.",
                    {"host": host, "brand": name, "registrable_domain": reg},
                )
            return (
                "lookalike.brand_in_domain", Severity.MEDIUM,
                f"'{uni}' includes the name '{blabel}' but is not a {name} domain; it belongs "
                f"to '{reg}'.",
                {"host": host, "brand": name, "registrable_domain": reg},
            )

    if "xn--" in host:
        return (
            "lookalike.idn", Severity.LOW,
            f"'{uni}' is an internationalised domain (shown in non-Latin characters).",
            {"host": host, "unicode": uni},
        )
    return None


@lru_cache(maxsize=4096)
def check_own_domain(host: str, own: str) -> tuple[str, Severity, str, dict] | None:
    """Is ``host`` made to look like ``own``, the recipient's own domain?

    Business email compromise uses domains like contos0.co.nz or contoso.co.nz.verify.top
    against contoso.co.nz. Stricter than the brand checks, because people's and companies'
    domains are often ordinary words: typos only count under the same ending (so
    watsons.co.nz doesn't match watson.geek.nz), and a name merely appearing inside another
    domain doesn't count at all.
    """
    if not host or "." not in host or host_matches(host, own):
        return None
    uni = to_unicode(host)
    reg = registrable_domain(uni)
    label, _, suffix = reg.partition(".")
    own_label, _, own_suffix = own.partition(".")
    if len(own_label) < 3:
        return None
    ev = {"host": host, "own_domain": own}

    if any(p != own_label and skeleton(p) == skeleton(own_label) for p in {label, *label.split("-")} if p):
        return ("lookalike.own_domain", Severity.HIGH,
                f"'{uni}' is made to look like your own domain '{own}' using look-alike characters.", ev)
    if re.search(r"(^|[.-])" + re.escape(own) + r"[.-]", uni):
        return ("lookalike.own_domain", Severity.HIGH,
                f"'{uni}' contains your own domain '{own}' but actually belongs to '{reg}'.", ev)
    if suffix == own_suffix and len(own_label) >= 5 and label != own_label:
        limit = 2 if len(own_label) >= 10 else 1
        if edit_distance(label, own_label, limit) <= limit:
            return ("lookalike.own_domain", Severity.HIGH,
                    f"'{reg}' differs from your own domain '{own}' by only "
                    f"{edit_distance(label, own_label, limit)} character(s).", ev)
    if label == own_label and suffix != own_suffix:
        return ("lookalike.own_domain_other_tld", Severity.LOW,
                f"'{reg}' uses the same name as your own domain '{own}' with a different ending. "
                "It may be another domain your organisation owns, or one registered to imitate it.", ev)
    return None


def _own_domains(email: ParsedEmail) -> list[str]:
    """The recipient's own domains (not free webmail, where the name isn't theirs)."""
    out = []
    for r in email.recipients:
        d = registrable_domain(r.domain)
        if d and not is_free_mail(d) and d not in out:
            out.append(d)
    return out


def analyze(email: ParsedEmail, ctx: Context) -> list[Finding]:
    targets: list[tuple[str, str]] = []
    if email.sender and email.sender.domain:
        targets.append(("sender", email.sender.domain))
    targets += [("reply-to", rt.domain) for rt in email.reply_to if rt.domain]
    for u in found_urls(email, ctx):
        for hop in u.hops:
            h = urls.host_of(hop)
            if h:
                targets.append(("link", h))

    own_domains = _own_domains(email)
    findings: list[Finding] = []
    link_groups: dict[str, dict] = {}
    seen: set[str] = set()
    for role, host in targets:
        if host in seen:
            continue
        seen.add(host)
        hit = next((h for own in own_domains if (h := check_own_domain(host, own))), None) or check_host(host)
        if not hit:
            continue
        fid, sev, explanation, ev = hit
        if role in ("sender", "reply-to") and sev == Severity.MEDIUM:
            sev = Severity.HIGH
        if role == "sender" and fid != "lookalike.idn":
            ctx.facts["sender_lookalike"] = True
        where = {"sender": "The sender's domain", "reply-to": "The Reply-To domain", "link": "A link's domain"}[role]
        if role == "link":
            # One finding per kind of link problem, with examples, as for other link checks.
            group = link_groups.get(fid)
            if group:
                group["count"] += 1
                if len(group["examples"]) < 5:
                    group["examples"].append(ev)
                continue
            link_groups[fid] = {"count": 1, "examples": [ev], "explanation": explanation, "severity": sev}
            continue
        findings.append(Finding(fid, CAT, sev, f"{where} {_WHAT[fid]}", explanation, {**ev, "role": role}))
    for fid, g in link_groups.items():
        title = f"A link's domain {_WHAT[fid]}"
        if g["count"] > 1:
            title = f"{g['count']} links' domains {_WHAT_PLURAL[fid]}"
        findings.append(Finding(fid, CAT, g["severity"], title, g["explanation"],
                                {"role": "link", "count": g["count"], "examples": g["examples"]}))
    return findings
