"""Analyzers each take a parsed message and return findings.

They share a :class:`Context` for options and for facts one analyzer establishes that
another uses (e.g. whether DMARC verified the From domain).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from ..models import Finding
from ..parse import ParsedEmail


@dataclass
class Options:
    # Authentication-Results headers are trusted only from these authserv-ids. When empty,
    # the topmost header (added by the final receiving server) is used.
    trusted_authserv_ids: tuple[str, ...] = ()
    # How many earlier messages the user has from the sender's domain, if the caller looked
    # it up (e.g. Claude searching the mailbox through a connector). None means unknown.
    sender_history: int | None = None


@dataclass
class Context:
    options: Options = field(default_factory=Options)
    facts: dict[str, Any] = field(default_factory=dict)


Analyzer = Callable[[ParsedEmail, Context], list[Finding]]


def found_urls(email: ParsedEmail, ctx: Context) -> list:
    """Every URL in the message, extracted once and shared between analyzers."""
    if "urls" not in ctx.facts:
        from .. import urls

        ctx.facts["urls"], ctx.facts["urls_truncated"] = urls.collect(email)
    return ctx.facts["urls"]


def all_analyzers() -> list[Analyzer]:
    # Order matters: auth and sender establish facts used later.
    from . import attachments, auth, content, links, lookalike, provider, sender

    return [
        auth.analyze, provider.analyze, sender.analyze, lookalike.analyze,
        links.analyze, attachments.analyze, content.analyze,
    ]
