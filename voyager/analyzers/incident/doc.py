"""Spec R7 (stage A3): one renderer for the report. The report is built once as a list of blocks; to_markdown and
to_html write the same blocks, so the Markdown report, the HTML report (and its print) say the same thing.

Blocks:
  ("h", level, text, anchor or None)
  ("p", inlines)
  ("ul", [item]) / ("ol", [item])      item: inlines, or (inlines, [blocks under it], {attrs} optional)
  ("table", head, rows, attrs)         rows: [[cell inlines]]; attrs: [{"class", "data-ep"}] per row, or None
  ("details", summary text, [blocks], open)
  ("card", anchor, classes, [blocks])  one episode's card: a box with an anchor in HTML, its blocks in Markdown
  ("raw", html, markdown or None)      HTML only (the drawn timeline, the filters, a script); its Markdown stand-in
Inlines: a str, or a list of: str (text), ("code", s), ("b", s), ("a", href, text), ("id", anchor, text).
Every text is escaped in HTML; nothing in a value becomes markup."""
import html
import re


def _e(s):
    return html.escape(str(s), quote=True)


def _code_md(s):
    s = str(s).replace("\r", " ").replace("\n", " ")
    ticks = max((len(m) for m in re.findall(r"`+", s)), default=0) + 1
    fence = "`" * ticks
    pad = " " if s.startswith("`") or s.endswith("`") or not s else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _parts(inl):
    return [inl] if isinstance(inl, str) else list(inl or [])


def inline_md(inl, cell=False):
    out = []
    for x in _parts(inl):
        if isinstance(x, str):                  # a table cell's text keeps its backslashes (CORP\\jdoe)
            out.append(x.replace("\\", "\\\\") if cell else x)
        elif x[0] == "code":
            out.append(_code_md(x[1]))
        elif x[0] == "b":
            out.append(f"**{x[1]}**")
        else:                                   # a link or an anchor: its text (the ids are the reference)
            out.append(str(x[2]))
    text = "".join(out)
    return text.replace("|", "\\|").replace("\n", " ") if cell else text


def inline_html(inl):
    out = []
    for x in _parts(inl):
        if isinstance(x, str):
            out.append(_e(x))
        elif x[0] == "code":
            out.append(f"<code>{_e(x[1])}</code>")
        elif x[0] == "b":
            out.append(f"<b>{_e(x[1])}</b>")
        elif x[0] == "a":
            out.append(f'<a href="{_e(x[1])}">{_e(x[2])}</a>')
        else:
            out.append(f'<span id="{_e(x[1])}">{_e(x[2])}</span>')
    return "".join(out)


def _item(it):
    """(inlines, blocks under it, attrs) of a list item: an item is inlines (a str or a list), or a tuple of them,
    the blocks under it and optionally its HTML attributes ({"data-ep": "E4"})."""
    if not isinstance(it, tuple):
        return it, [], {}
    return it[0], it[1], it[2] if len(it) > 2 else {}


def iter_markdown(blocks):
    """Stream Markdown chunks matching to_markdown(blocks) byte-for-byte without joining the whole document."""
    pending_blanks = 0
    emitted = False
    for line in _md_iter(blocks, ""):
        if line == "":
            if emitted:
                pending_blanks += 1
            continue
        if emitted:
            yield "\n" * (pending_blanks + 1)
            pending_blanks = 0
        yield line
        emitted = True
    yield "\n"


def to_markdown(blocks):
    return "".join(iter_markdown(blocks))


def _md_iter(blocks, ind):
    for b in blocks:
        k = b[0]
        if k == "h":
            yield f"{ind}{'#' * b[1]} {b[2]}"
            yield ""
        elif k == "p":
            yield ind + inline_md(b[1])
            yield ""
        elif k in ("ul", "ol"):
            for n, it in enumerate(b[1], 1):
                inl, sub, _ = _item(it)
                yield f"{ind}{f'{n}.' if k == 'ol' else '-'} {inline_md(inl)}"
                if sub:
                    for x in _md_iter(sub, ind + "   "):
                        if x.strip():
                            yield x
            yield ""
        elif k == "table":
            head, rows = b[1], b[2]
            yield ind + "| " + " | ".join(head) + " |"
            yield ind + "|" + " --- |" * len(head)
            for r in rows:
                yield ind + "| " + " | ".join(inline_md(c, cell=True) for c in r) + " |"
            yield ""
        elif k == "details":
            yield f"{ind}<details><summary>{b[1]}</summary>"
            yield ""
            yield from _md_iter(b[2], ind)
            yield f"{ind}</details>"
            yield ""
        elif k == "card":
            yield from _md_iter(b[3], ind)
        elif k in ("raw", "raw_iter") and b[2]:
            yield ind + b[2]
            yield ""


def iter_html(blocks):
    """Stream HTML chunks matching to_html(blocks) byte-for-byte without joining the whole document."""
    first = True
    for line in _html_iter(blocks):
        if first:
            first = False
            yield line
        else:
            yield "\n" + line


def to_html(blocks):
    return "".join(iter_html(blocks))


def _html_iter(blocks):
    for b in blocks:
        k = b[0]
        if k == "h":
            yield f'<h{b[1]}{f" id={chr(34)}{_e(b[3])}{chr(34)}" if b[3] else ""}>{_e(b[2])}</h{b[1]}>'
        elif k == "p":
            yield f"<p>{inline_html(b[1])}</p>"
        elif k in ("ul", "ol"):
            yield f"<{k}>"
            for it in b[1]:
                inl, sub, at = _item(it)
                yield (f"<li{''.join(f' {k2}={chr(34)}{_e(v)}{chr(34)}' for k2, v in at.items())}>"
                       f"{inline_html(inl)}")
                if sub:
                    yield from _html_iter(sub)
                yield "</li>"
            yield f"</{k}>"
        elif k == "table":
            head, rows, attrs = b[1], b[2], b[3] if len(b) > 3 else None
            yield "<table><tr>" + "".join(f"<th>{_e(c)}</th>" for c in head) + "</tr>"
            for i, r in enumerate(rows):
                a = (attrs or [None] * len(rows))[i] or {}
                at = "".join(f' {k2}="{_e(v)}"' for k2, v in a.items())
                yield f"<tr{at}>" + "".join(f"<td>{inline_html(c)}</td>" for c in r) + "</tr>"
            yield "</table>"
        elif k == "details":
            yield f"<details{' open' if len(b) > 3 and b[3] else ''}><summary>{_e(b[1])}</summary>"
            yield from _html_iter(b[2])
            yield "</details>"
        elif k == "card":
            yield f'<div class="{_e(" ".join(["card"] + list(b[2])))}" id="{_e(b[1])}" data-ep="{_e(b[1])}">'
            yield from _html_iter(b[3])
            yield "</div>"
        elif k == "raw":
            yield b[1]
        elif k == "raw_iter":
            yield from b[1]
