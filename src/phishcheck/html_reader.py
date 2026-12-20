"""Read an HTML email body the way the recipient sees it, and record what they don't see.

Uses only the standard library ``html.parser``, which is forgiving of the broken markup
common in both marketing and phishing mail. This is a heuristic renderer: it understands
inline styles and the ``hidden`` attribute, not CSS stylesheets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

_VOID = frozenset(
    "area base br col embed hr img input link meta param source track wbr".split()
)
# Deeper nesting than this isn't tracked (children inherit the deepest tracked state).
_MAX_DEPTH = 1000
_SKIP_CONTENT = frozenset({"script", "style", "head", "title", "template", "noscript"})
_BLOCK = frozenset(
    "p div br tr li h1 h2 h3 h4 h5 h6 table section article header footer blockquote td".split()
)

_ZERO_SIZE = re.compile(r"^\s*0(?:\.0+)?\s*(?:px|pt|em|rem|%)?\s*$")
_TINY_FONT = re.compile(r"^\s*(0(?:\.\d+)?|1)\s*(?:px|pt)\s*$|^\s*0(?:\.0+)?\s*(?:em|rem|%)?\s*$")


@dataclass
class Link:
    href: str
    text: str = ""


@dataclass
class Form:
    action: str
    has_password: bool = False


@dataclass
class HtmlView:
    visible_text: str = ""
    hidden_text: str = ""
    links: list[Link] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    has_meta_refresh: bool = False
    images: int = 0  # visible images, not counting 1x1 tracking pixels


def _parse_style(style: str) -> dict[str, str]:
    out = {}
    for decl in style.split(";"):
        if ":" in decl:
            k, v = decl.split(":", 1)
            out[k.strip().lower()] = v.strip().lower().replace("!important", "").strip()
    return out


def _is_hidden(tag: str, attrs: dict[str, str]) -> bool:
    if "hidden" in attrs:
        return True
    if tag == "input" and attrs.get("type", "").lower() == "hidden":
        return True
    style = _parse_style(attrs.get("style", ""))
    if not style:
        return False
    if style.get("display") == "none" or style.get("visibility") in ("hidden", "collapse"):
        return True
    if "font-size" in style and _TINY_FONT.match(style["font-size"]):
        return True
    if "opacity" in style and _ZERO_SIZE.match(style["opacity"]):
        return True
    clipped = style.get("overflow") == "hidden"
    for dim in ("max-height", "height", "max-width", "width"):
        if clipped and dim in style and _ZERO_SIZE.match(style[dim]):
            return True
    color = style.get("color")
    background = style.get("background-color") or style.get("background")
    if color and background and color == background:
        return True
    # Text pushed far off-screen.
    for pos in ("left", "top", "text-indent", "margin-left"):
        v = style.get(pos, "")
        if re.match(r"^-\s*\d{4,}", v):
            return True
    return False


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        # Stack of (tag, hidden, skip) for open elements.
        self.stack: list[tuple[str, bool, bool]] = []
        self.open_count: dict[str, int] = {}
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.links: list[Link] = []
        self.forms: list[Form] = []
        self.meta_refresh = False
        self.images = 0
        self._link: Link | None = None

    @property
    def _hidden(self) -> bool:
        return bool(self.stack) and self.stack[-1][1]

    @property
    def _skip(self) -> bool:
        return bool(self.stack) and self.stack[-1][2]

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = {k.lower(): (v or "") for k, v in attrs_list}
        hidden = self._hidden or _is_hidden(tag, attrs)
        skip = self._skip or tag in _SKIP_CONTENT

        if tag == "a" and attrs.get("href"):
            self._link = Link(href=attrs["href"].strip())
            self.links.append(self._link)
        elif tag == "form":
            self.forms.append(Form(action=attrs.get("action", "").strip()))
        elif tag == "input" and attrs.get("type", "").lower() == "password":
            if self.forms:
                self.forms[-1].has_password = True
            else:
                self.forms.append(Form(action="", has_password=True))
        elif tag == "img" and attrs.get("src") and not hidden and not (
                attrs.get("width", "").strip() in ("0", "1") or attrs.get("height", "").strip() in ("0", "1")):
            self.images += 1
        elif tag == "meta" and attrs.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = True
        elif tag in ("area",) and attrs.get("href"):
            self.links.append(Link(href=attrs["href"].strip(), text=attrs.get("alt", "")))

        if tag in _BLOCK and not skip:
            (self.hidden if hidden else self.visible).append("\n")
        if tag not in _VOID and len(self.stack) < _MAX_DEPTH:
            self.stack.append((tag, hidden, skip))
            self.open_count[tag] = self.open_count.get(tag, 0) + 1

    def _pop(self) -> None:
        tag = self.stack.pop()[0]
        self.open_count[tag] -= 1

    def handle_startendtag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        depth = len(self.stack)
        self.handle_starttag(tag, attrs_list)
        if len(self.stack) > depth:
            self._pop()

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._link = None
        # Ignore stray end tags in O(1); otherwise pop to the matching open tag. Each
        # element is pushed and popped once, so the whole document stays linear.
        if not self.open_count.get(tag):
            return
        while self.stack:
            if self.stack[-1][0] == tag:
                self._pop()
                break
            self._pop()

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        if self._hidden:
            self.hidden.append(data)
            return
        self.visible.append(data)
        if self._link is not None:
            self._link.text += data


def _squash(parts: list[str]) -> str:
    text = "".join(parts)
    text = re.sub(r"[ \t\r\f\v\u00a0]+", " ", text)
    text = re.sub(r" *\n[ \n]*", "\n", text)
    return text.strip()


def read_html(html: str) -> HtmlView:
    reader = _Reader()
    try:
        reader.feed(html)
        reader.close()
    except Exception:  # noqa: BLE001 - malformed HTML must never stop the analysis
        pass
    for link in reader.links:
        link.text = " ".join(link.text.split())
    return HtmlView(
        visible_text=_squash(reader.visible),
        hidden_text=_squash(reader.hidden),
        links=reader.links,
        forms=reader.forms,
        has_meta_refresh=reader.meta_refresh,
        images=reader.images,
    )
