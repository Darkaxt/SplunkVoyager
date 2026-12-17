"""Excel workbooks (.xlsx) written straight into the zip, standard library only (Stage 4.2, X1).

Voyager writes no CSV: a CSV opened in Excel runs a logged value such as =HYPERLINK(...) as a formula. Here every
string is an inline string, so Excel shows it as text and never evaluates it. Rows stream into the zip one at a
time, so memory does not grow with the number of rows (no shared-strings table either).

Nothing is cut to fit Excel (section N, no count caps):
- characters XML cannot hold (control characters, lone surrogates, a carriage return) are written as Excel's
  _xHHHH_ escapes, and a literal _xHHHH_ in a value is escaped too, so Excel shows every value exactly;
- a value longer than a cell holds shows its start and a pointer, and continues whole in the "Long values" sheet;
- a sheet longer than Excel's row limit continues in "<name> (2)", "<name> (3)", ... with its header.
"""
import hashlib
import json
import math
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

MAX_ROWS = 1_048_576            # rows of a sheet, the header included
MAX_CELL = 32_767               # characters (UTF-16 units) of a cell
LONG_SHEET = "Long values"

_LITERAL = re.compile(r"_(x[0-9A-Fa-f]{4}_)")
_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0d\x0e-\x1f\ufffe\uffff\ud800-\udfff]")
_ESCAPE = re.compile(r"_x([0-9A-Fa-f]{4})_")
_BAD_NAME = re.compile(r"[\[\]:*?/\\]")


def escape(s):
    """The text as Excel stores it: a literal _xHHHH_ protected, then every character XML can't hold escaped."""
    if "_x" in s:
        s = _LITERAL.sub(r"_x005F_\1", s)
    if s.isascii() and s.isprintable():         # the common case: nothing XML can't hold (saves a regex pass)
        return s
    return _ILLEGAL.sub(lambda m: "_x%04X_" % ord(m.group()), s)


def unescape(s):
    """What Excel shows for stored text (the inverse of escape); used to read Voyager's workbooks back."""
    return _ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), s) if isinstance(s, str) else s


def _xml(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _units(s):
    """Length in UTF-16 units, as Excel counts it."""
    return len(s) + sum(1 for ch in s if ord(ch) > 0xFFFF) if len(s) * 2 > MAX_CELL else len(s)


def _col(i, _cache={}):
    c = _cache.get(i)
    if c is None:
        n, c = i + 1, ""
        while n:
            n, r = divmod(n - 1, 26)
            c = chr(65 + r) + c
        _cache[i] = c
    return c


def _pieces(esc, size):
    """Escaped text cut into pieces of at most `size` characters, never inside an _xHHHH_ escape."""
    out, pos = [], 0
    while pos < len(esc):
        end = min(pos + size, len(esc))
        if end < len(esc) and esc.find("_x", pos, end + 1) != -1:
            # escapes as Excel reads them, left to right from the piece's start: a protected literal
            # _x005F_x0041_ is one escape then plain text, though its closing "_" opens a lookalike
            for m in _ESCAPE.finditer(esc, pos, end + 6):
                if m.start() < end < m.end():
                    end = m.start() if m.start() > pos else m.end()
                    break
        out.append(esc[pos:end])
        pos = end
    return out


class _Book:
    digests = None

    def __init__(self, z, long_path):
        self.z, self.names, self.long_path, self.long_fh, self.long_n = z, [], long_path, None, 0

    def name(self, want):
        base = _BAD_NAME.sub("_", str(want or "Sheet")).strip("'") or "Sheet"
        n, k = base[:31], 1
        while n.lower() in {x.lower() for x in self.names} or (n == LONG_SHEET and want != LONG_SHEET):
            k += 1
            sfx = f" ({k})"
            n = base[:31 - len(sfx)] + sfx
        return n

    def long(self, esc):
        """A value too long for its cell: its pieces go to the Long values sheet; the cell gets its start."""
        self.long_n += 1
        ref = f"L{self.long_n}"
        if self.long_fh is None:
            self.long_fh = open(self.long_path, "w", encoding="utf-8")
        size = MAX_CELL // 2                       # astral characters count twice
        for i, p in enumerate(_pieces(esc, size), 1):
            self.long_fh.write(json.dumps([ref, i, p]) + "\n")
        note = f" … [continues whole in sheet '{LONG_SHEET}', value {ref}]"
        head = _pieces(esc, max(1, size - len(note)))[0]
        return head + note

    def cell(self, ref, v):
        if type(v) is str:                          # most values: checked first (this runs once per cell)
            esc = escape(v)
        elif v is None:
            return ""
        elif isinstance(v, bool):
            return f'<c r="{ref}" t="b"><v>{int(v)}</v></c>'
        elif isinstance(v, int) and abs(v) < 10 ** 15:
            return f'<c r="{ref}"><v>{v}</v></c>'
        elif isinstance(v, float) and math.isfinite(v):
            return f'<c r="{ref}"><v>{v!r}</v></c>'
        else:
            esc = escape(str(v))
        if len(esc) * 2 > MAX_CELL and _units(esc) > MAX_CELL:
            esc = self.long(esc)
        return f'<c r="{ref}" t="inlineStr"><is><t xml:space="preserve">{_xml(esc)}</t></is></c>'

    @staticmethod
    def text(ref, esc, style=""):
        return f'<c r="{ref}" t="inlineStr"{style}><is><t xml:space="preserve">{_xml(esc)}</t></is></c>'

    def _write(self, idx, header, row, rows, pre_escaped):
        head = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetViews><sheetView workbookViewId="0"' + (' tabSelected="1"' if idx == 1 else '') + '>'
                '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'
                '<sheetData>')
        from voyager.progress import checkpoint
        digest = hashlib.sha256() if self.digests is not None else None

        def flush():
            block = "".join(buf).encode("utf-8")
            if digest is not None:
                digest.update(block)
            f.write(block)

        n, buf, size = 0, [head], 0
        with self.z.open(f"xl/worksheets/sheet{idx}.xml", "w", force_zip64=True) as f:
            r = 1
            buf.append(f'<row r="1">' + "".join(self.text(f"{_col(i)}1", escape(str(h)), ' s="1"')
                                               for i, h in enumerate(header)) + "</row>")
            done = False
            while True:
                if row is None:
                    done = True
                    break
                if not n % 512:
                    checkpoint()
                r += 1
                if pre_escaped:
                    cells = "".join(self.text(f"{_col(i)}{r}", v) if isinstance(v, str) else self.cell(f"{_col(i)}{r}", v)
                                    for i, v in enumerate(row))
                else:
                    cells = "".join(self.cell(f"{_col(i)}{r}", v) for i, v in enumerate(row))
                s = f'<row r="{r}">{cells}</row>'
                buf.append(s)
                size += len(s)
                n += 1
                if size > 1 << 16:
                    flush()
                    buf, size = [], 0
                if r >= MAX_ROWS:
                    row = next(rows, None)
                    if row is None:
                        done = True
                    else:                           # the next sheet starts with this row
                        self._pending = row
                    break
                row = next(rows, None)
            buf.append("</sheetData></worksheet>")
            flush()
        if digest is not None:
            self.digests.append(digest.hexdigest())
        return n, done


def write_xlsx(path, sheets, *, parts=None):
    """Writes the workbook at path (atomically). sheets: iterable of (name, header, rows); rows: iterable of
    sequences of None, bool, int, float, str or anything else (written as its str()).
    Returns {"rows": data rows written, "sheets": sheet names, "long_values": values continued in Long values}."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    long_path = path.with_name(path.name + ".long.tmp")
    total = 0
    b = None
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:   # 1: far less CPU, a slightly larger file
            b = _Book(z, long_path)
            for name, header, rows in sheets:
                total += (parts.write if parts else _sheet)(b, name, header, rows)
            if not b.names:
                _sheet(b, "Sheet1", [], [])
            if b.long_fh is not None:
                b.long_fh.close()
                b.long_fh = None

                def longs():
                    with open(long_path, encoding="utf-8") as fh:
                        for line in fh:
                            yield json.loads(line)
                _sheet(b, LONG_SHEET, ["value", "part", "text"], longs(), pre_escaped=True)
            _parts(z, b.names)
        os.replace(tmp, path)
        return {"rows": total, "sheets": list(b.names), "long_values": b.long_n}
    finally:
        if b and b.long_fh is not None:
            b.long_fh.close()
        for p in (tmp, long_path):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass


MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def write_temp(sheets, name="export.xlsx"):
    """write_xlsx into a new temporary folder; returns the workbook's path (the folder goes on failure)."""
    d = Path(tempfile.mkdtemp(prefix="voyager-xlsx-"))
    try:
        write_xlsx(d / name, sheets)
        return d / name
    except BaseException:
        shutil.rmtree(d, ignore_errors=True)
        raise


def stream_and_remove(path, chunk=1 << 16):
    """The bytes of a write_temp workbook a chunk at a time; its folder is removed once read (or abandoned)."""
    try:
        with open(path, "rb") as fh:
            while True:
                b = fh.read(chunk)
                if not b:
                    return
                yield b
    finally:
        shutil.rmtree(Path(path).parent, ignore_errors=True)


def _sheet(b, want, header, rows, pre_escaped=False):
    """One logical sheet over as many Excel sheets as its rows need."""
    rows = iter(rows)
    total, k = 0, 1
    row = next(rows, None)
    while True:
        name = b.name(want if k == 1 else f"{_BAD_NAME.sub('_', str(want or 'Sheet'))[:31 - len(f' ({k})')]} ({k})")
        b.names.append(name)
        b._pending = None
        n, done = b._write(len(b.names), header, row, rows, pre_escaped)
        total += n
        if done:
            return total
        row, k = b._pending, k + 1


def _parts(z, names):
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" '
          'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          '<Override PartName="/xl/styles.xml" '
          'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
          + "".join(f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
                    'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                    for i in range(1, len(names) + 1)) + '</Types>')
    z.writestr("[Content_Types].xml", ct)
    z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
               'officeDocument" Target="xl/workbook.xml"/></Relationships>')
    z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
               'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
               + "".join(f'<sheet name="{_xml(n).replace(chr(34), "&quot;")}" sheetId="{i}" r:id="rId{i}"/>'
                         for i, n in enumerate(names, 1)) + '</sheets></workbook>')
    z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
               + "".join(f'<Relationship Id="rId{i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                         f'relationships/worksheet" Target="worksheets/sheet{i}.xml"/>' for i in range(1, len(names) + 1))
               + f'<Relationship Id="rId{len(names) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
               'relationships/styles" Target="styles.xml"/></Relationships>')
    z.writestr("xl/styles.xml", '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
               '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
               '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
               '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
               '<fills count="2"><fill><patternFill patternType="none"/></fill>'
               '<fill><patternFill patternType="gray125"/></fill></fills>'
               '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
               '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
               '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
               '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
               '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
               '</styleSheet>')


_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_LONG_NOTE = re.compile(r" … \[continues whole in sheet '" + re.escape(LONG_SHEET) + r"', value (L\d+)\]$")


def _col_index(ref):
    n = 0
    for ch in ref:
        if not ch.isalpha():
            break
        n = n * 26 + ord(ch.upper()) - 64
    return n - 1


def _stream_sheet(z, idx):
    """The rows of worksheet idx of a Voyager workbook as stored (escaped text, typed numbers), one at a time."""
    from xml.etree.ElementTree import iterparse
    with z.open(f"xl/worksheets/sheet{idx}.xml") as fh:
        parent = None
        for ev, el in iterparse(fh, events=("start", "end")):
            if ev == "start":
                if el.tag == _NS + "sheetData":
                    parent = el                 # each row read is removed from it, so memory stays flat
                continue
            if el.tag != _NS + "row":
                continue
            row = []
            for c in el.iter(_NS + "c"):
                i = _col_index(c.get("r", ""))
                while len(row) < i:
                    row.append("")
                t = c.get("t")
                if t == "inlineStr":
                    row.append("".join(x.text or "" for x in c.iter(_NS + "t")))
                else:
                    v = c.findtext(_NS + "v")
                    if v is None:
                        row.append("")
                    elif t == "b":
                        row.append(v == "1")
                    elif t in ("s", "str"):
                        row.append(v)
                    else:
                        row.append(int(v) if re.fullmatch(r"-?\d+", v) else float(v))
            el.clear()
            if parent is not None:
                parent.remove(el)
            yield row


def read_rows(path, name):
    """The rows of a sheet a Voyager workbook holds, header first, as write_xlsx was given them: text unescaped,
    long values whole again, a sheet continued in "<name> (2)", ... read on. Streamed; nothing when there is no
    such sheet."""
    with zipfile.ZipFile(path) as z:
        names = re.findall(r'<sheet name="([^"]*)"', z.read("xl/workbook.xml").decode("utf-8"))
        names = [unescape(n.replace("&quot;", '"').replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))
                 for n in names]
        if name not in names:
            return
        parts = [names.index(name) + 1]
        while parts[-1] < len(names):              # the continuations follow it, named as _sheet names them
            k = len(parts) + 1
            if names[parts[-1]] != f"{_BAD_NAME.sub('_', name)[:31 - len(f' ({k})')]} ({k})":
                break
            parts.append(parts[-1] + 1)
        longs = None
        if LONG_SHEET in names:
            longs = {}
            for r in _stream_sheet(z, names.index(LONG_SHEET) + 1):
                if len(r) >= 3 and r[0] != "value":
                    longs.setdefault(r[0], []).append(r[2])
        width = None
        for k, idx in enumerate(parts):
            for j, row in enumerate(_stream_sheet(z, idx)):
                if j == 0:
                    if k:
                        continue                  # a continued sheet repeats the header
                    width = len(row)
                row = row + [""] * (width - len(row)) if width and len(row) < width else row
                out = []
                for v in row:
                    if isinstance(v, str):
                        m = longs is not None and _LONG_NOTE.search(v)
                        out.append(unescape("".join(longs[m.group(1)]) if m and m.group(1) in longs else v))
                    else:
                        out.append(v)
                yield out
