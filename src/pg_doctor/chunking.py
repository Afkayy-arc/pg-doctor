"""Split the Postgres (SGML) and Supabase (MDX) docs into sections that each keep a citable URL."""

import html
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

MAX_CHARS = 1600


@dataclass(frozen=True)
class Chunk:
    source: str
    url: str
    title: str
    body: str


def split_body(text: str, limit: int = MAX_CHARS) -> list[str]:
    """Pack paragraphs up to `limit`; a single longer paragraph is cut hard."""
    parts, cur = [], ""
    for para in re.split(r"\n\s*\n", text.strip()):
        for piece in (para[i : i + limit] for i in range(0, len(para), limit)):
            if cur and len(cur) + len(piece) + 2 > limit:
                parts.append(cur)
                cur = ""
            cur = f"{cur}\n\n{piece}" if cur else piece
    return [*parts, cur] if cur.strip() else parts


def slug(heading: str) -> str:
    return re.sub(r"\s+", "-", re.sub(r"[^\w\s-]", "", heading.lower()).strip())


def mdx(text: str, path: str) -> Iterator[Chunk]:
    """`path` is relative to content/, e.g. guides/database/postgres/row-level-security."""
    page = path
    if m := re.match(r"---\n(.*?)\n---\n", text, re.S):
        if t := re.search(r"^title:\s*(.+)$", m[1], re.M):
            page = t[1].strip().strip("'\"")
        text = text[m.end() :]
    base = f"https://supabase.com/docs/{path}"
    trail: list[str] = []
    url, lines, fenced = base, [], False

    def flush() -> Iterator[Chunk]:
        body = re.sub(r"</?[A-Z][^>]*>", "", "\n".join(lines))
        for part in split_body(body):
            yield Chunk("supabase", url, " > ".join([page, *trail]), part)

    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            fenced = not fenced
        h = None if fenced else re.match(r"(#{2,4})\s+(.+)", line)
        if h:
            yield from flush()
            name = re.sub(r"\s*\[#[\w-]+\]\s*$", "", h[2]).replace("`", "")
            custom = re.search(r"\[#([\w-]+)\]\s*$", h[2])
            trail = [*trail[: len(h[1]) - 2], name]
            url, lines = f"{base}#{custom[1] if custom else slug(name)}", []
        elif fenced or not re.match(r"(import|export)\s", line):
            lines.append(line)
    yield from flush()


TOKEN = re.compile(r"<!--.*?-->|<!\[CDATA\[(.*?)\]\]>|<(/?)([a-zA-Z][\w]*)([^>]*)>", re.S)
SECTION = re.compile(r"chapter|sect[1-5]|refentry|refsect[1-3]|appendix")
BLOCK = {"para", "programlisting", "screen", "synopsis", "listitem", "term", "row", "title", "refsynopsisdiv"}


def sgml(text: str) -> Iterator[Chunk]:
    """Page URLs follow the published docs: one page per chapter, sect1 or refentry."""
    stack: list[dict] = []
    pos, in_title = 0, False

    def add(raw: str) -> None:
        if stack:
            stack[-1]["title" if in_title else "text"] += raw

    def flush() -> Iterator[Chunk]:
        if not stack:
            return
        top = stack[-1]
        body = re.sub(r"[ \t]+\n", "\n", top["text"])
        top["text"] = ""
        page = next((s for s in reversed(stack) if s["page"] and s["id"]), None)
        if not page:
            return
        url = f"https://www.postgresql.org/docs/17/{page['id'].lower()}.html"
        if top is not page and top["id"]:
            url += f"#{top['id'].upper()}"
        titles = [re.sub(r"\s+", " ", s["title"]).strip() for s in stack]
        for part in split_body(body):
            yield Chunk("postgres", url, " > ".join(t for t in titles if t), part)

    for m in TOKEN.finditer(text):
        add(html.unescape(text[pos : m.start()]))
        pos = m.end()
        if m[1] is not None:
            add(m[1])
        if not m[3]:
            continue
        tag, closing = m[3].lower(), bool(m[2])
        if SECTION.fullmatch(tag):
            yield from flush()
            if closing:
                if stack:
                    stack.pop()
            else:
                ident = re.search(r'id="([^"]+)"', m[4])
                stack.append({"id": ident[1] if ident else "", "title": "", "text": "",
                              "page": tag in ("chapter", "sect1", "refentry", "appendix")})
        elif tag == "title" and stack and not stack[-1]["text"].strip() and (closing or not stack[-1]["title"]):
            in_title = not closing
        elif tag == "refentrytitle" and stack and not stack[-1]["title"] and not closing:
            in_title = True
        elif tag == "refentrytitle" and closing:
            in_title = False
        elif tag in BLOCK:
            add("\n\n" if closing or tag != "listitem" else "\n")


def load(postgres_dir: Path | None, supabase_dir: Path | None) -> Iterator[Chunk]:
    if postgres_dir:
        for f in sorted((postgres_dir / "doc/src/sgml").rglob("*.sgml")):
            if not f.name.startswith("release"):
                yield from sgml(f.read_text())
    if supabase_dir:
        root = supabase_dir / "apps/docs/content"
        for f in sorted((root / "guides").rglob("*.mdx")):
            if not f.name.startswith("_"):
                yield from mdx(f.read_text(), str(f.relative_to(root).with_suffix("")))
