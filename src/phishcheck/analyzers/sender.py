"""Who the message claims to be from, and where replies would actually go."""

from __future__ import annotations

import re

from ..domains import Brand, host_matches, is_free_mail, load_brands, registrable_domain
from ..models import Finding, Severity
from ..parse import ParsedEmail
from . import Context

CAT = "sender"
_EXEC_TITLE = re.compile(
    r"\b(ceo|cfo|coo|cto|chief\s+\w+\s+officer|managing\s+director|president|chair(?:man|woman|person)?|"
    r"founder|owner|director|head\s+of\s+\w+|payroll|accounts\s+(?:payable|receivable)|finance\s+(?:team|manager|director))\b",
    re.I,
)
_EMAIL_IN_TEXT = re.compile(r"[\w.+'-]+@[\w-]+(?:\.[\w-]+)+", re.UNICODE)


def brands_named_in(text: str) -> list[Brand]:
    """Brands whose keywords appear as whole words (or, for '=' keywords, the whole text)."""
    norm = " ".join(re.sub(r"[^\w\s]", " ", text.lower()).split())
    found = []
    for brand in load_brands():
        for kw in brand.keywords:
            if kw.startswith("="):
                if norm == kw[1:]:
                    found.append(brand)
                    break
            elif re.search(r"(?<!\w)" + re.escape(kw) + r"(?!\w)", norm):
                found.append(brand)
                break
    return found


def analyze(email: ParsedEmail, ctx: Context) -> list[Finding]:
    findings: list[Finding] = []
    sender = email.sender

    if (sender is None or "@" not in sender.address) and email.source == "outlook_msg_no_headers":
        findings.append(
            Finding(
                "sender.not_recorded", CAT, Severity.INFO,
                "The .msg file doesn't record an internet sender address",
                "Normal for drafts and sent items saved from Outlook. Sender checks were skipped.",
            )
        )
        return findings

    if sender is None or "@" not in sender.address:
        findings.append(
            Finding(
                "sender.missing", CAT, Severity.HIGH,
                "The From address is missing or malformed",
                f"Could not read a sender address from the From header: {email.raw_from!r}",
                {"raw_from": email.raw_from[:200]},
            )
        )
        return findings

    domain = sender.domain
    ctx.facts["sender_domain"] = domain
    ctx.facts["sender_free_mail"] = is_free_mail(domain)

    if len(email.from_) > 1:
        findings.append(
            Finding(
                "sender.multiple_from", CAT, Severity.MEDIUM,
                "The message lists more than one sender",
                "Multiple From addresses are rare in genuine mail and can confuse which one "
                "your mail app shows.",
                {"from": [a.address for a in email.from_]},
            )
        )

    if "=?" in sender.address:
        findings.append(
            Finding(
                "sender.encoded_address", CAT, Severity.HIGH,
                "The sender's address contains encoded text",
                f"'{sender.address}' hides part of the address in an encoded form, which isn't valid "
                "in an email address. Some mail apps decode it for display, so the address you see "
                "may not be the real one.",
                {"address": sender.address},
            )
        )

    if host_matches(domain, "onmicrosoft.com"):
        findings.append(
            Finding(
                "sender.default_tenant_domain", CAT, Severity.MEDIUM,
                "Sent from a default Microsoft 365 trial address (onmicrosoft.com)",
                f"'{sender.address}' uses the address Microsoft gives every new Microsoft 365 "
                "account. Anyone can create one in minutes; established organisations send "
                "from their own domain.",
                {"address": sender.address},
            )
        )

    # Display name that contains a different email address: "PayPal <service@paypal.com>" <x@evil.com>
    for shown in _EMAIL_IN_TEXT.findall(sender.display_name):
        if shown.lower() != sender.address.lower():
            findings.append(
                Finding(
                    "sender.display_name_address", CAT, Severity.HIGH,
                    "The sender's name shows a different email address",
                    f"The name displays '{shown}', but the message actually comes from "
                    f"'{sender.address}'. Mail apps that show only the name hide this.",
                    {"display_name": sender.display_name, "address": sender.address},
                )
            )
            break

    # Display name claims a brand the sending domain doesn't belong to.
    claimed = [b for b in brands_named_in(sender.display_name) if not b.owns(domain) or is_free_mail(domain)]
    if claimed:
        brand = claimed[0]
        # Free webmail, or a name that shows one of the brand's real addresses, is deliberate.
        shown_brand_address = any(brand.owns(a.rsplit("@", 1)[1]) for a in _EMAIL_IN_TEXT.findall(sender.display_name))
        free = is_free_mail(domain) or shown_brand_address
        ctx.facts["claimed_brand"] = brand.name
        findings.append(
            Finding(
                "sender.brand_impersonation", CAT, Severity.HIGH if free else Severity.MEDIUM,
                f"The sender's name says '{brand.name}', but the address is not one of theirs",
                f"The message is from '{sender.address}'. {brand.name} sends from "
                f"{', '.join(brand.domains[:4])}."
                + (" It is a free personal email account, which organisations don't use for official mail."
                   if is_free_mail(domain) else "")
                + (f" The name even shows a {brand.name} address, which isn't where the email came from."
                   if shown_brand_address else ""),
                {"display_name": sender.display_name, "address": sender.address, "brand": brand.name},
            )
        )

    org = _impersonates_recipient_org(email, domain)
    findings += org
    if org:
        ctx.facts["impersonates_recipient_org"] = True

    # An executive or finance title on a free webmail address: the classic opening of
    # "CEO fraud" (gift cards, urgent transfers).
    if is_free_mail(domain) and _EXEC_TITLE.search(sender.display_name):
        ctx.facts["exec_from_webmail"] = True
        findings.append(
            Finding(
                "sender.exec_from_webmail", CAT, Severity.MEDIUM,
                "The sender uses a senior or finance job title from a free webmail address",
                f"'{sender.display_name}' writes from '{sender.address}'. Executives and finance "
                "teams use their organisation's email, so a request from this address claiming to "
                "be one should be checked by phone or in person before acting on it.",
                {"display_name": sender.display_name, "address": sender.address},
            )
        )

    history = ctx.options.sender_history
    if history == 0:
        findings.append(
            Finding(
                "sender.first_contact", CAT, Severity.LOW,
                "You've never had email from this sender's domain before",
                f"Your mailbox has no earlier messages from '{registrable_domain(domain)}'. That's "
                "normal for a new contact, but a first-time sender claiming to be your bank, a "
                "supplier you pay, a colleague or your own IT is a strong warning sign.",
                {"domain": registrable_domain(domain)},
            )
        )
    elif history:
        findings.append(
            Finding(
                "sender.known_contact", CAT, Severity.INFO,
                f"You've had earlier email from this sender's domain ({history}{'+' if history >= 5 else ''})",
                "A familiar domain is reassuring only if the address is genuine: hijacked accounts "
                "send from familiar addresses too, so this never lowers the risk.",
                {"domain": registrable_domain(domain), "earlier_messages": history},
            )
        )

    # Replies go somewhere else.
    for rt in email.reply_to:
        rt_domain = rt.domain
        if not rt_domain or registrable_domain(rt_domain) == registrable_domain(domain):
            continue
        free_rt = is_free_mail(rt_domain)
        if free_rt and not is_free_mail(domain):
            ctx.facts["reply_to_webmail"] = True
        findings.append(
            Finding(
                "sender.reply_to_mismatch", CAT, Severity.HIGH if free_rt and not is_free_mail(domain) else Severity.LOW,
                "Replies would go to a different address",
                f"The message is from '{sender.address}' but replies go to '{rt.address}'."
                + (" Sending from an organisation's address while collecting replies at a free "
                   "email account is a common invoice and payment scam." if free_rt and not is_free_mail(domain) else
                   " This is common in marketing mail, and a warning sign when the message asks you to reply with information or payment."),
                {"from": sender.address, "reply_to": rt.address},
            )
        )
        break

    return findings


def _impersonates_recipient_org(email: ParsedEmail, sender_domain: str) -> list[Finding]:
    """'monkey.org Server <admin@unrelated.example>' sent to someone@monkey.org.

    Fake 'your mailbox is full / your password expires' messages pretend to come from the
    recipient's own email administrator. Organisations' real IT notices come from their
    own domain.
    """
    sender_org = registrable_domain(sender_domain)
    for rcpt in email.recipients:
        rdomain = registrable_domain(rcpt.domain)
        if not rdomain or is_free_mail(rdomain) or rdomain == sender_org:
            continue
        rlabel = rdomain.split(".")[0]
        name = email.sender.display_name.lower() if email.sender else ""
        named = rdomain in name or rcpt.address.lower() in name or (
            len(rlabel) >= 4 and re.search(r"(?<![\w-])" + re.escape(rlabel) + r"(?![\w-])", name)
        )
        if named:
            return [
                Finding(
                    "sender.impersonates_recipient_org", CAT, Severity.HIGH,
                    "The sender's name uses your own organisation's name, but the email comes from outside it",
                    f"The sender calls itself '{email.sender.display_name}', which refers to "
                    f"'{rdomain}' (your address is at that domain), but the email was sent from "
                    f"'{sender_domain}'. Fake 'mailbox full' and 'password expiring' notices use "
                    "this trick; real notices from your own IT come from your own domain.",
                    {"display_name": email.sender.display_name, "sender_domain": sender_domain, "recipient_domain": rdomain},
                )
            ]
    return []
