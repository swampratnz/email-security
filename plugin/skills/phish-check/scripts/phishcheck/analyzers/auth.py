"""Sender authentication: SPF, DKIM and DMARC as recorded by the receiving server.

We do not re-verify signatures (that needs DNS lookups and the message exactly as
received). We read the ``Authentication-Results`` header the receiving server added.
Anyone can put a fake ``Authentication-Results`` header in a message they send, so only
the topmost one (added last, by the recipient's own server) is trusted, or one from an
explicitly trusted server such as ``mx.google.com``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..domains import is_free_mail, normalise_host, registrable_domain
from ..models import Finding, Severity
from ..parse import ParsedEmail
from . import Context

CAT = "auth"


@dataclass
class MethodResult:
    method: str
    result: str
    props: dict[str, str] = field(default_factory=dict)
    comment: str = ""


@dataclass
class AuthResults:
    authserv_id: str
    results: list[MethodResult]

    def get(self, method: str) -> list[MethodResult]:
        return [r for r in self.results if r.method == method]


def _split_comments(value: str) -> tuple[str, list[str]]:
    """Remove (possibly nested) RFC 5322 comments, returning text and the comments."""
    out, comments, depth, buf = [], [], 0, []
    for ch in value:
        if ch == "(":
            depth += 1
            if depth == 1:
                buf = []
                continue
        elif ch == ")" and depth:
            depth -= 1
            if depth == 0:
                comments.append("".join(buf))
                out.append(" ")
                continue
        if depth:
            buf.append(ch)
        else:
            out.append(ch)
    return "".join(out), comments


def parse_authentication_results(value: str) -> AuthResults | None:
    value = " ".join(value.split())
    segments = value.split(";")
    head, _ = _split_comments(segments[0])
    head_tokens = head.split()
    if not head_tokens:
        return None
    # Microsoft 365 omits the authserv-id and starts straight with "spf=...".
    if "=" in head_tokens[0]:
        authserv_id, result_segments = "", segments
    else:
        authserv_id, result_segments = head_tokens[0].lower(), segments[1:]
    results = []
    for seg in result_segments:
        text, comments = _split_comments(seg)
        tokens = text.split()
        if not tokens or "=" not in tokens[0]:
            continue
        method, result = tokens[0].split("=", 1)
        props = {}
        for tok in tokens[1:]:
            if "=" in tok:
                k, v = tok.split("=", 1)
                props[k.lower()] = v.strip('"')
        results.append(
            MethodResult(method.split("/")[0].lower(), result.lower(), props, " ".join(comments))
        )
    return AuthResults(authserv_id=authserv_id, results=results)


_RECEIVED_BY = re.compile(r"\bby\s+([^\s;()\[\]]+)", re.I)
# Microsoft 365 writes Authentication-Results without a server name; its own servers
# appear in the Received headers above it under these domains.
_MICROSOFT_RECEIVERS = ("outlook.com", "office365.com", "outlook.cn")
# Mailbox providers whose receiving servers always stamp their own Authentication-Results.
# A "pass" recorded by one of these (in its own place in the delivery trail) is believed;
# from any other server it might have been written by the sender, so it's reported as
# unconfirmed. Users can add their own server with --trust-authserv.
_KNOWN_PROVIDERS = frozenset({
    "google.com", *_MICROSOFT_RECEIVERS, "yahoo.com", "yahoodns.net", "icloud.com", "apple.com",
    "messagingengine.com", "fastmail.com", "zoho.com", "zohomail.com", "protonmail.ch", "proton.me",
    "gmx.net", "web.de", "aol.com", "yandex.net", "mail.ru", "mimecast.com", "pphosted.com",
})


def _by_domain(received: str) -> str | None:
    """The registrable domain of the server that wrote a Received header; None when it
    names no host or only an IP address (as Google's internal hops do)."""
    m = _RECEIVED_BY.search(received)
    if not m:
        return None
    host = m.group(1).rstrip(".").lower()
    if ":" in host or re.fullmatch(r"[\d.]+", host) or "." not in host:
        return None
    return registrable_domain(host)


def _receiving_block(email: ParsedEmail) -> tuple[str | None, int]:
    """The recipient's mail provider and where its part of the delivery trail ends.

    Each server that handles a message adds a Received header on top, so the recipient's
    own provider wrote the topmost ones. Its domain is the first named server from the
    top; its block ends at the first Received header from a different domain. Anything a
    sender wrote is below that point.
    """
    provider, end = None, len(email.headers)
    for i, (k, v) in enumerate(email.headers):
        if k.lower() != "received":
            continue
        domain = _by_domain(v)
        if domain is None:
            continue
        if provider is None:
            provider = domain
        elif domain != provider and not (provider in _MICROSOFT_RECEIVERS and domain in _MICROSOFT_RECEIVERS):
            end = i
            break
    return provider, end


def select_trusted(email: ParsedEmail, ctx: Context) -> tuple[AuthResults | None, str]:
    """The Authentication-Results to use, and how far to trust it:

    "confirmed"   written by a known provider (or one the user named) in its own place
    "unconfirmed" in the right place, but from a server we can't vouch for: a failure
                  still counts against the email, a pass is not believed
    "untrusted"   present, but not in the receiving server's part of the trail: ignored
    "none"        no results at all
    """
    candidates = [
        (i, p) for i, (k, v) in enumerate(email.headers)
        if k.lower() == "authentication-results" and (p := parse_authentication_results(v))
    ]
    if not candidates:
        return None, "none"
    trusted = [t.lower() for t in ctx.options.trusted_authserv_ids]
    if trusted:
        for _, p in candidates:
            if p.authserv_id in trusted:
                return p, "confirmed"
        return None, "untrusted"
    provider, end = _receiving_block(email)
    index, top = candidates[0]  # the topmost: added last, by the final receiving server
    if provider is None or index > end:
        return None, "untrusted"
    if top.authserv_id:
        if registrable_domain(top.authserv_id) != provider:
            return None, "untrusted"
    elif provider not in _MICROSOFT_RECEIVERS:
        return None, "untrusted"
    return top, ("confirmed" if provider in _KNOWN_PROVIDERS else "unconfirmed")


_COMPAUTH_REASONS = {
    "000": "the message failed explicit authentication (DMARC)",
    "001": "the message failed Microsoft's implicit authentication",
    "1xx": "authentication passed",
    "2xx": "soft-passed implicit authentication",
    "3xx": "not checked for composite authentication",
    "4xx": "bypassed authentication checks",
    "6xx": "the message claims to be from your own organisation but failed authentication",
    "7xx": "passed due to an anti-spoofing allow",
    "9xx": "an admin rule overrode the result",
}


def _is_microsoft(email: ParsedEmail) -> bool:
    return any(k.lower().startswith(("x-ms-exchange", "x-forefront-antispam", "x-microsoft-antispam")) for k, _ in email.headers)


def _domain_of(value: str) -> str:
    value = value.strip().lstrip("@")
    return normalise_host(value.rsplit("@", 1)[-1]) if value else ""


def analyze(email: ParsedEmail, ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    ar, trust = select_trusted(email, ctx)
    from_domain = email.sender.domain if email.sender else ""
    confirmed = trust == "confirmed"
    # Only confirmed results remove the "authentication wasn't checked" limitation.
    ctx.facts["auth_checked"] = confirmed
    ctx.facts["dmarc_pass"] = False

    if ar is None:
        if trust == "untrusted":
            findings.append(
                Finding(
                    "auth.untrusted_results", CAT, Severity.INFO,
                    "The message carries authentication results that can't be confirmed",
                    "An Authentication-Results header is present, but nothing shows it was added "
                    "by a mail server that handled this message, so it was ignored: the sender "
                    "could have written it. Normal for forwarded or copied messages.",
                )
            )
        findings.append(
            Finding(
                "auth.missing", CAT, Severity.INFO,
                "Sender authentication results not available",
                "The message has no Authentication-Results header from a trusted receiving "
                "server, so SPF, DKIM and DMARC could not be checked. This is normal for "
                "copied or forwarded messages; it is not itself a sign of phishing.",
            )
        )
        return findings

    if not confirmed:
        findings.append(
            Finding(
                "auth.unconfirmed_server", CAT, Severity.INFO,
                "Authentication results come from a mail server that can't be confirmed",
                f"The results were recorded by '{ar.authserv_id or 'an unnamed server'}', which isn't a "
                "mail provider known to stamp its own results. Failures still count against the "
                "email, but a pass isn't believed: the sender could have written it.",
                {"authserv_id": ar.authserv_id},
            )
        )

    summary = {m: (ar.get(m)[0].result if ar.get(m) else "none") for m in ("spf", "dkim", "dmarc")}
    if any(r.result == "pass" for r in ar.get("dkim")):
        summary["dkim"] = "pass"
    authserv = ar.authserv_id or ("Microsoft 365" if ar.get("compauth") or _is_microsoft(email) else "receiving server")
    ctx.facts["auth_summary"] = {"authserv_id": authserv, "confirmed": confirmed, **summary}
    if ar.get("compauth"):
        ctx.facts["auth_summary"]["compauth"] = ar.get("compauth")[0].result
    evidence_base = {"authserv_id": authserv, "from_domain": from_domain}

    # DMARC: the result that actually ties the visible From domain to the sender.
    dmarc = ar.get("dmarc")
    if dmarc:
        d = dmarc[0]
        header_from = normalise_host(d.props.get("header.from", ""))
        policy = d.props.get("action", "")  # Microsoft: action=none|quarantine|reject|oreject
        m = re.search(r"\bp=(\w+)", d.comment, re.I)
        if m:
            policy = m.group(1).lower()
        ev = {**evidence_base, "header_from": header_from, "policy": policy}
        if header_from and from_domain and header_from != from_domain:
            findings.append(
                Finding(
                    "auth.header_from_mismatch", CAT, Severity.MEDIUM,
                    "Authentication result is for a different From domain",
                    f"DMARC was evaluated for '{header_from}' but the From address is at "
                    f"'{from_domain}'. The message may have more than one From header.",
                    ev,
                )
            )
        if d.result in ("pass", "bestguesspass") and not confirmed:
            findings.append(
                Finding(
                    "auth.pass_unconfirmed", CAT, Severity.INFO,
                    f"The message claims a DMARC pass for '{header_from or from_domain}', but that can't be confirmed",
                    "The pass was recorded by a server that can't be confirmed, so it is not treated "
                    "as evidence that the sender is genuine.",
                    ev,
                )
            )
        elif d.result == "pass":
            ctx.facts["dmarc_pass"] = True
            findings.append(
                Finding(
                    "auth.dmarc_pass", CAT, Severity.INFO,
                    f"The sender domain '{header_from or from_domain}' is verified (DMARC pass)",
                    "The message really did come from the domain in the From address. This "
                    "does not mean the domain is trustworthy: attackers can pass DMARC for "
                    "lookalike domains they own.",
                    ev,
                )
            )
        elif d.result == "fail":
            findings.append(
                Finding(
                    "auth.dmarc_fail", CAT, Severity.HIGH,
                    "The From address is forged or unverified (DMARC fail)",
                    f"The receiving server could not confirm the message came from "
                    f"'{header_from or from_domain}'. Genuine mail from organisations with "
                    "DMARC set up passes this check.",
                    ev,
                )
            )
        elif d.result == "none":
            findings.append(
                Finding(
                    "auth.dmarc_none", CAT, Severity.LOW,
                    "The sender domain publishes no DMARC policy",
                    f"'{from_domain}' has no DMARC record, so nothing stops others from "
                    "sending mail that claims to be from it.",
                    ev,
                )
            )
        elif d.result == "bestguesspass":
            findings.append(
                Finding(
                    "auth.dmarc_bestguess", CAT, Severity.INFO,
                    f"The sender domain '{header_from or from_domain}' matches, but publishes no DMARC policy",
                    "Microsoft found the message consistent with the From domain, but the domain "
                    "doesn't publish a DMARC policy, so this is a weaker check than a DMARC pass.",
                    ev,
                )
            )
        elif d.result in ("temperror", "permerror"):
            findings.append(
                Finding(
                    "auth.dmarc_error", CAT, Severity.LOW,
                    "DMARC could not be evaluated",
                    f"The receiving server reported DMARC '{d.result}'.",
                    ev,
                )
            )

    # SPF
    spf = ar.get("spf")
    if spf:
        s = spf[0]
        ev = {**evidence_base, "smtp_mailfrom": s.props.get("smtp.mailfrom", "")}
        if s.result == "fail":
            findings.append(
                Finding(
                    "auth.spf_fail", CAT, Severity.MEDIUM,
                    "The sending server is not authorised for the sender's domain (SPF fail)",
                    "The domain owner says this server may not send its mail. Forwarded mail "
                    "can also fail SPF, so this matters most alongside other findings.",
                    ev,
                )
            )
        elif s.result == "softfail":
            findings.append(
                Finding(
                    "auth.spf_softfail", CAT, Severity.LOW,
                    "The sending server is probably not authorised (SPF softfail)",
                    "The domain owner marks this server as unlikely to be legitimate.",
                    ev,
                )
            )

    # DKIM
    dkim = ar.get("dkim")
    if dkim and not any(r.result == "pass" for r in dkim) and any(r.result == "fail" for r in dkim):
        findings.append(
            Finding(
                "auth.dkim_fail", CAT, Severity.MEDIUM,
                "The message's digital signature is invalid (DKIM fail)",
                "The message was altered after signing, or the signature is fake.",
                {**evidence_base, "domains": [r.props.get("header.d") or _domain_of(r.props.get("header.i", "")) for r in dkim]},
            )
        )

    # Microsoft's composite authentication: its own verdict on whether the sender is
    # spoofed, combining SPF, DKIM, DMARC and its implicit checks. Only reported when it
    # adds something beyond a DMARC failure already reported above.
    comp = ar.get("compauth")
    if comp and comp[0].result == "fail" and not (dmarc and dmarc[0].result == "fail"):
        reason = comp[0].props.get("reason", "")
        findings.append(
            Finding(
                "auth.compauth_fail", CAT, Severity.HIGH,
                "Microsoft could not verify the sender (composite authentication failed)",
                "Microsoft 365's combined sender check failed"
                + (f" (reason {reason}: {_COMPAUTH_REASONS.get(reason[:1] + 'xx', _COMPAUTH_REASONS.get(reason, 'see Microsoft documentation'))})" if reason else "")
                + ". The From address is probably spoofed.",
                {**evidence_base, "reason": reason},
            )
        )

    # Without a DMARC verdict, check whether anything that passed is for the From domain.
    if not dmarc and from_domain and not is_free_mail(from_domain):
        passed_domains = {
            registrable_domain(r.props.get("header.d") or _domain_of(r.props.get("header.i", "")))
            for r in dkim
            if r.result == "pass"
        } | {registrable_domain(_domain_of(r.props.get("smtp.mailfrom", ""))) for r in spf if r.result == "pass"}
        passed_domains.discard("")
        if passed_domains and registrable_domain(from_domain) not in passed_domains:
            findings.append(
                Finding(
                    "auth.unaligned", CAT, Severity.MEDIUM,
                    "Authentication passed, but for a different domain than the From address",
                    f"Checks passed for {sorted(passed_domains)}, not for '{from_domain}', so "
                    "the From address itself is unverified.",
                    {**evidence_base, "passed_domains": sorted(passed_domains)},
                )
            )

    return findings
