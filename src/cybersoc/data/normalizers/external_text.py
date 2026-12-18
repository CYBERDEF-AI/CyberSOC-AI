"""Readable text from ATT&CK markdown and CWE XHTML. The markup stays in the native fields."""

import html
import re
import xml.etree.ElementTree as ET
from collections.abc import Callable

XHTML = "{http://www.w3.org/1999/xhtml}"
BLOCKS = {"div", "p", "table", "tbody", "caption"}
INLINE = {"b", "i", "span"}

# Citation names may hold one level of parentheses.
CITATION = re.compile(r"(\s*)\(Citation: [^()]*(?:\([^()]*\)[^()]*)*\)")
WEB_LINK = re.compile(r"\[([^\]]+)\]\(https?://[^)\s]+\s*\)")
LINK_BY_ID = re.compile(r"\(LinkById\s*:\s*(\w+)\)")
REFERENCE = re.compile(r"( *)\[(REF-\d+)\]")
# Words after which a reference is the object of the sentence, so its title must remain.
TAKES_REFERENCE = re.compile(
    r"(?:\b(?:see|in|with|to|by|from|and|or|of|per|the|at|on|using|under)|\()\s*$", re.IGNORECASE
)


def tidy(text: str) -> str:
    """Trim lines, and allow at most one blank line. Leading spaces are kept as indentation."""
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace(" ", " ")
    text = text.replace("​", "").replace("\t", "    ")
    lines = [line.rstrip() for line in text.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def _drop_citation(match: re.Match) -> str:
    following = match.string[match.end() : match.end() + 1]
    return match[1] if following.isalnum() else ""


def attack_text(description: str) -> str:
    """Remove citations and link targets. Placeholders such as <PID> are content and stay."""
    text = CITATION.sub(_drop_citation, description)
    text = LINK_BY_ID.sub(r"(\1)", WEB_LINK.sub(r"\1", text))
    text = re.sub(r"</?code>", "`", text)
    text = re.sub(r"<br ?/?>", "\n", re.sub(r"</?b>", "", text))
    text = re.sub(r"&#?\w+;", lambda entity: html.unescape(entity[0]), text)
    return tidy(text)


def cwe_citations(text: str, title: Callable[[str], str]) -> str:
    """Remove reference markers, or name the work where the sentence needs an object."""

    def replace(match):
        if TAKES_REFERENCE.search(text[: match.start()]):
            return f'{match[1]}"{title(match[2])}"'
        return match[1] if text[match.end() : match.end() + 1].isalnum() else ""

    return tidy(REFERENCE.sub(replace, text))


class _Page:
    """Lay out XHTML as lines. Source line breaks are formatting, as in a browser."""

    def __init__(self) -> None:
        self.lines, self.line, self.indent = [], "", 0

    def write(self, text: str | None) -> None:
        text = re.sub(r"[ \t\r\n]+", " ", text or "")
        self.line += text if self.line and not self.line.endswith(" ") else text.lstrip(" ")

    def end_line(self, force: bool = False) -> None:
        if self.line.strip() or force:
            self.lines.append("  " * self.indent + self.line.rstrip() if self.line.strip() else "")
        self.line = ""

    def element(self, node: ET.Element) -> None:
        tag = node.tag.removeprefix(XHTML)
        if tag == "br":
            self.end_line(force=True)
        elif tag == "img":
            self.write(f"[image: {node.attrib['alt']} ({node.attrib['src']})]")
        elif tag == "sup":
            self.write("^")
            self.children(node)
        elif tag in {"ul", "ol"}:
            self.end_line()
            for number, item in enumerate(node, 1):
                first, *rest = _layout(item).split("\n")
                margin = "  " * self.indent
                self.lines.append(f"{margin}{f'{number}.' if tag == 'ol' else '-'} {first}")
                self.lines.extend(f"{margin}  {line}" for line in rest if line)
        elif tag == "tr":
            self.end_line()
            cells = (_layout(cell).replace("\n", " ") for cell in node)
            self.lines.append(f"| {' | '.join(cells)} |")
        elif tag in BLOCKS:
            indented = "margin-left" in node.get("style", "")
            if not self.line.endswith("⁠"):
                self.end_line()
            self.indent += indented
            self.children(node)
            self.end_line(force=tag == "p")
            self.indent -= indented
        elif tag in INLINE:
            self.children(node)
        else:
            raise ValueError(f"unexpected XHTML element: {tag}")

    def children(self, node: ET.Element) -> None:
        self.write(node.text)
        for child in node:
            self.element(child)
            self.write(child.tail)


def _layout(node: ET.Element) -> str:
    page = _Page()
    page.children(node)
    page.end_line()
    return tidy("\n".join(page.lines))


def xhtml_text(node: ET.Element) -> str:
    """Render mixed content with its paragraphs, lists, tables and code lines."""
    if not len(node):
        lines = (node.text or "").strip().split("\n")
        if node.tag.endswith("}Example_Code"):
            return "\n".join(line.strip() for line in lines)
        return " ".join(" ".join(lines).split())
    return _layout(node)
