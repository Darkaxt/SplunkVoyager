"""Q3: default-deny anonymiser.

A body carries only: fixed template text, shape tokens from `shape.TOKENS`, numbers (counts and lengths), the
pseudonym, and key names that pass `key_ok` (every segment a generic field-name word, the key not equal to any
value seen). Every other key becomes `<key#N>`. `leaks` then checks the finished body against every value and real
name of the sample; `anonymised_body` refuses (raises `Blocked`) on any hit.
"""
from __future__ import annotations

import functools
import json
import os
import re
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path

from voyager.sources.shape import (  # noqa: F401  (keywords, segments: imported from here elsewhere)
    _KEY_RE, PARSE_STATES, STOPWORDS, collapse, keywords, normalize, segments, token)

BODY_LIMIT = 60_000            # GitHub refuses an issue or comment body over 65,536 characters


class Blocked(Exception):
    def __init__(self, categories):
        super().__init__("body blocked: " + ", ".join(categories))
        self.categories = categories


def key_ok(key: str, values: set, extra: set, deny_segments: frozenset = frozenset()) -> bool:
    """`values` should hold lowercased values (`render` passes them so); a key equal to one never leaves."""
    if not (1 <= len(key) <= 40) or not _KEY_RE.fullmatch(key) or sum(c.isdigit() for c in key) > 2:
        return False
    if key in values or key.lower() in values:
        return False
    allowed = keywords() | {w.lower() for w in extra}
    segs = segments(key)
    return all((seg in allowed or seg.isdigit()) and seg not in deny_segments for seg in segs)


# Words the template itself writes, and the words inside tokens: a value equal to one of them cannot be told
# apart from the template, and is public vocabulary anyway.
TEMPLATE_WORDS = frozenset("""
splunktego source sample events event formats format length lines line min max p50 p95 timestamps timestamp key
keys seen value values shapes shape splunk says not trusted field fields count distinct of the and per
json kv csv syslog xml text empty ipv4 ipv6 int float hex uuid ts iso8601 epoch email url domain path win unix
word words none up to kept are traffic counts
parsed whole with outside template templates only first each free replaced by their lengths dropped masked
joined its number samples withheld leak check found in it them more shown body would pass github character limit
other past counted header after before table notes without yet still every when that this has have been report reports
parser metrics family families recognised unrecognised partly read chosen detection owner bound scores mapped filled from
time ms reading readings combined log request iis http windows network id not keys
unknown least half signatures side newest hours window over parse envelope
""".split()) | STOPWORDS


def _family_words() -> frozenset:
    """The families' own vocabulary (family names, field names, text-reading labels, fixed event types): code
    constants, never data."""
    from voyager import families
    from voyager.families import app, mail, unix, windows
    words = set()
    for fam in families.FAMILIES:
        words.add(fam.name.lower())
        for f in fam.fields:
            words.update(segments(f))
        for label in fam.text_labels:
            words.update(w.lower() for w in re.findall(r"[A-Za-z]+", label))
    for sec, label in windows._CLASSIC:
        for part in (sec or "", label):
            words.update(w.lower() for w in re.findall(r"[A-Za-z]+", part))
    words.update(w.lower() for w in app._LEVELS)
    words.update(w.lower() for w in mail.EVENTS)
    words.update(unix._ACTIONS.values())
    return frozenset(words)


TEMPLATE_WORDS = TEMPLATE_WORDS | _family_words()


def _says_values(splunk_says) -> set:
    out = set()
    for f in (splunk_says or {}).values():
        vals = f.get("values") or []
        if isinstance(vals, str):
            try:
                vals = json.loads(vals)
            except ValueError:
                vals = []
        out.update(str(v.get("value", "")) for v in vals if isinstance(v, dict))
        out.update(str(f.get(k)) for k in ("min", "max") if f.get(k) not in (None, ""))
    return out


def _shapes(tokens: dict) -> str:
    return ", ".join(f"`{t}` {n}" for t, n in sorted(tokens.items(), key=lambda kv: (-kv[1], kv[0])))


_PIECES = re.compile(r"\w+|\W")


class _Starts:
    """The first words of a set of values, as a filter: a text's word that starts none of them starts no value, so
    nothing beginning there is looked up. A wrong yes only costs that lookup; there is no wrong no. Two megabytes
    whatever the number of values."""

    BITS = 1 << 24

    def __init__(self, values=()):
        self._bits = bytearray(self.BITS >> 3)
        for v in values:
            self.add(v)

    def add(self, value: str):
        m = _PIECES.match(value)
        if m:
            for h in self._at(m.group(0)):
                self._bits[h >> 3] |= 1 << (h & 7)

    def _at(self, word):
        h = hash(word)
        return h & (self.BITS - 1), (h >> 24) & (self.BITS - 1)

    def __contains__(self, word) -> bool:
        a, b = self._at(word)
        return bool(self._bits[a >> 3] >> (a & 7) & 1 and self._bits[b >> 3] >> (b & 7) & 1)


class ValueSet:
    """Lowercased sample values for the key test and the leak check, in a temporary on-disk SQLite table so a
    month of logs costs disk pages, not RAM. Values under 3 characters, all digits, or over 200 characters are
    never looked up (`leaks` skips them; a key is at most 40), so they are not kept: a two-letter value such as
    "ip" or "os" is therefore never caught by the leak check. `directory`: where the table's file goes (deleted on
    `close`); without one SQLite picks its own temporary location."""

    def __init__(self, directory=None):
        self.path = None
        if directory is not None:
            Path(directory).mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(prefix="values-", suffix=".db", dir=directory)
            os.close(fd)
            self.path = Path(name)
        self.db = sqlite3.connect(str(self.path) if self.path else "")
        self.db.execute("PRAGMA journal_mode=OFF")
        self.db.execute("PRAGMA synchronous=OFF")
        self.db.execute("PRAGMA cache_size=-32768")
        self.db.execute("CREATE TABLE v (s TEXT PRIMARY KEY) WITHOUT ROWID")
        self._buf: list = []
        self._asked: dict = {}               # a text's words repeat: what was looked up is kept, up to ASKED words
        self.starts = _Starts()

    ASKED = 300_000

    def add(self, value: str):
        s = str(value).strip().lower()
        if 3 <= len(s) <= 200 and not s.isdigit():
            self._buf.append((s,))
            self.starts.add(s)
            if len(self._buf) >= 20_000:
                self._flush()

    def update(self, values):
        for v in values:
            self.add(v)

    def _flush(self):
        if self._buf:
            self.db.executemany("INSERT OR IGNORE INTO v VALUES (?)", self._buf)
            self._buf = []
            self._asked.clear()

    def __contains__(self, s) -> bool:
        return any(True for _ in self.hits((str(s).lower(),)))

    def hits(self, items):
        """The lowercased `items` that are values, looked up 500 at a time."""
        self._flush()
        items = list(items)
        new = [x for x in dict.fromkeys(items) if x not in self._asked]
        if len(self._asked) + len(new) > self.ASKED:
            self._asked.clear()
            new = list(dict.fromkeys(items))
        for i in range(0, len(new), 500):
            b = new[i:i + 500]
            self._asked.update(dict.fromkeys(b, False))
            self._asked.update((r[0], True) for r in self.db.execute(
                f"SELECT s FROM v WHERE s IN ({','.join('?' * len(b))})", b))
        yield from [x for x in dict.fromkeys(items) if self._asked[x]]

    def close(self):
        self.db.close()
        if self.path is not None:
            self.path.unlink(missing_ok=True)


class _Lookup:
    """`in` over lowercased values (a ValueSet, or a plain set lowered here) and names."""

    def __init__(self, values, names):
        self.values = values if isinstance(values, ValueSet) else {str(v).strip().lower() for v in values}
        self.names = {str(n).strip().lower() for n in names}

    def __contains__(self, s) -> bool:
        s = str(s).lower()
        return s in self.names or s in self.values


_WORD_TOKENS = ("<word>", "<Word>", "<WORD>")


def render(pseudonym: str, profile: dict, splunk_says: dict | None, values, names: set, extra: set) -> str:
    """K1: `splunk_says` is not shown (Splunk's own extraction is not trusted); `anonymised_body` still adds its
    values to the leak check."""
    banned = _Lookup(values, names)
    nms = _checked_names(names)
    name_segs = frozenset(seg for n in names for seg in segments(n) if len(seg) >= 3 and seg not in keywords())
    events = int(profile.get("events") or 0)
    numbered: dict[str, str] = {}
    clear_parts: set = set()

    def structural(key, n):
        """K2: a key made of words, in at least 10 events and 5% of the sample (`n`: events that carry it), no
        piece of it a value or name of the sample."""
        if not (1 <= len(key) <= 40) or not _KEY_RE.fullmatch(key) or sum(c.isdigit() for c in key) > 2:
            return False
        if n < 10 or n * 20 < events or key in banned:
            return False
        for seg in segments(key):
            if len(seg) > 30 or seg in name_segs:
                return False
            if not (seg.isdigit() and len(seg) <= 2) and not (seg.isalpha() and token(seg) in _WORD_TOKENS):
                return False
        return not _found(f"`{key}`", banned.values, nms)

    def name_of(key, n):
        if key_ok(key, banned, extra, name_segs) or structural(key, n):
            clear_parts.update(part for part in re.split(r"[.@\[\]]+", key) if part)
            return f"`{key}`"
        if key not in numbered:
            numbered[key] = f"<key#{len(numbered) + 1}>"
        return numbered[key]

    def shown(kind, x):
        """K3: a piece as it may leave. A kept word that is a value or name is masked; a key shows as K2 decided."""
        if kind == "w" and (x in banned or any(seg in name_segs for seg in segments(x))):
            return ["t", token(x)]
        if kind == "k" and not x.startswith("<"):
            if x in clear_parts or key_ok(x, banned, extra, name_segs):
                return ["k", x]
            return ["k", numbered.get(x, "<key>")]
        return [kind, x]

    ln, li = profile.get("length", {}), profile.get("lines", {})
    out = [f"<!-- splunktego:{pseudonym} -->", f"## Source {pseudonym}", "",
           f"Sample: {events} events"
           + (", up to 10 kept per shape (the counts are of the sample, not of the traffic)" if profile.get("per_shape") else "")
           + ". Formats: "
           + ", ".join(f"{k} {v}" for k, v in sorted(profile.get("formats", {}).items())) + ".",
           f"Length: min {ln.get('min', 0)}, p50 {ln.get('p50', 0)}, p95 {ln.get('p95', 0)}, max {ln.get('max', 0)}."
           f" Lines: min {li.get('min', 0)}, max {li.get('max', 0)}.",
           "Timestamps: " + (_shapes(profile.get("timestamps", {})) or "none") + "."]
    by_format: dict = {}
    for fs, n in (profile.get("parse") or {}).items():
        f, _, state = fs.partition(":")
        by_format.setdefault(f, {})[state] = n
    if by_format:                                                       # K5
        out.append("Parsed: " + "; ".join(
            f + " " + ", ".join(f"{by_format[f][st]} {st}" for st in PARSE_STATES if st in by_format[f])
            for f in sorted(by_format)) + ".")
    out += ["", "| Key | Seen | Value shapes |", "| --- | --- | --- |"]
    for key, k in profile.get("keys", {}).items():
        out.append(f"| {name_of(key, int(k.get('events') or 0))} | {k['n']} | {_shapes(k['tokens'])} |")
    if profile.get("other_keys"):
        out += ["", f"Other keys: {profile['other_keys']} occurrences of keys past the first {len(profile['keys'])}, not profiled."]

    size = [len("\n".join(out))]

    def add(lines):
        out.extend(lines)
        size[0] += sum(len(x) + 1 for x in lines)

    def fits(text):
        return size[0] + len(text) + 1 <= BODY_LIMIT

    def fence(text):
        return text.replace("~~~", "~ ~ ~")

    _parser_metrics(profile, events, add, fits, fence, name_of, shown, banned, nms)

    samples = profile.get("samples") or []
    if samples:                                                         # K3
        add(["", "### Samples", "", f"The first {len(samples)} events of the sample, values replaced by their shape."])
        for i, ps in enumerate(samples, 1):
            text = fence("".join(x for _, x in collapse([shown(kind, x) for kind, x in ps])))
            block = ["", "~~~", text, "~~~"]
            if _found(text, banned.values, nms):
                add(["", f"Sample {i} withheld: the leak check found a sample value or name in it."])
            elif not fits("\n".join(block) + "\n### Line templates"):
                add(["", f"Sample {i} not shown: with its {len(text)} characters the body would pass GitHub's "
                          "65,536-character limit."])
            else:
                add(block)

    lines: Counter = Counter()
    for ps, n in profile.get("templates") or []:
        lines[fence("".join(x for _, x in normalize([shown(kind, x) for kind, x in ps])))] += n
    if lines:                                                           # K4
        add(["", "### Line templates", "",
             "The first line of each key=value, syslog, free-text, or unwrapped container log event, values replaced by "
             "their shape (lengths dropped, masked words joined), with its number of events.", "", "~~~"])
        held = held_n = over = over_n = 0
        for line, n in sorted(lines.items(), key=lambda kv: (-kv[1], kv[0])):
            row = f"{n}\t{line}"
            if _found(line, banned.values, nms):
                held, held_n = held + 1, held_n + n
            elif over or not fits(row + "\n~~~"):
                over, over_n = over + 1, over_n + n
            else:
                add([row])
        add(["~~~"])
        if profile.get("other_templates"):
            add(["", f"Other templates: {profile['other_templates']} events past the first {len(profile['templates'])}"
                     " distinct templates, counted only."])
        if held:
            add(["", f"{held} templates ({held_n} events) withheld: the leak check found a sample value or name in them."])
        if over:
            add(["", f"{over} more templates ({over_n} events) not shown: the body would pass GitHub's "
                     "65,536-character limit."])
    return "\n".join(out) + "\n"


def _parser_metrics(profile, events, add, fits, fence, name_of, shown, banned, nms):
    """L3: how the chosen family's parser read the sample: counts, value shapes, key names (as K2 shows them) and
    the family's own labels; templates of the events it did not read. No values."""
    from voyager import families
    fam, fams = profile.get("family"), profile.get("families") or {}
    if not fam or not fams:
        return
    read = max(int(d.get("events") or 0) for d in fams.values())
    over = f" over the first {read:,} events" if read < events else ""
    scores = "Scores: " + ", ".join(f"{n} {round(s * 100)}%" for n, s in fam.get("scores") or []) + "."
    lines = ["", "### Parser metrics", ""]
    sig = profile.get("signatures")
    if sig:
        tot = int(sig.get("events") or 0)
        per = sorted((sig.get("families") or {}).items(), key=lambda kv: (-kv[1], kv[0]))
        lines += [f"Splunk-side signatures over the {sig.get('window', 'window')}: {tot:,} events; "
                  + ", ".join(f"{n} {c:,} ({round(100 * c / tot) if tot else 0}%)" for n, c in per) + ".", ""]
    name = fam.get("name")
    m = fams.get(name) if name else None
    if not m:
        add(lines + [f"Family: unknown. No family recognised at least half of the events{over}. {scores}"])
        return
    impl = families.get(name)
    n, rec = int(m.get("events") or 0), int(m.get("recognised") or 0)
    pct = round(100 * rec / n) if n else 0
    lines += [f"Family: {name} (parser {name} v{m.get('version')}), chosen by "
              f"{'the owner' if fam.get('bound') else 'detection'}: {rec} of {n} events recognised ({pct}%){over}. "
              + scores,
              f"Read: {rec} recognised, {m.get('partly', 0)} partly, {n - rec - int(m.get('partly') or 0)} not read.",
              "Readings: " + (", ".join(f"{r} {c}" for r, c in sorted((m.get("readings") or {}).items(),
                                                                       key=lambda kv: (-kv[1], kv[0]))) or "none")
              + ".",
              f"Parse time: {1e6 * float(m.get('seconds') or 0) / max(n, 1):.2f} ms per 1,000 events.",
              "", "| Field | Filled | Value shapes | From |", "| --- | --- | --- | --- |"]

    def src_name(s, c):
        if s.startswith("text: "):
            return s if impl is not None and s[6:] in impl.text_labels else "text: (other)"
        if impl is not None and impl.alias(s) and s not in banned and not _found(f"`{s}`", banned.values, nms):
            return f"`{s}`"
        return name_of(s, c)

    fill, shapes, src = m.get("fill") or {}, m.get("shapes") or {}, m.get("src") or {}
    for canon in (impl.fields if impl else sorted(fill)):
        frm = ", ".join(f"{src_name(s, c)} {c}" for s, c in sorted((src.get(canon) or {}).items(),
                                                                  key=lambda kv: (-kv[1], kv[0])))
        lines.append(f"| {canon} | {fill.get(canon, 0)} | {_shapes(shapes.get(canon) or {})} | {frm} |")
    unm = sorted((m.get("unmapped") or {}).items(), key=lambda kv: (-kv[1], kv[0]))
    lines += ["", "Keys not mapped (in recognised events): "
              + (", ".join(f"{name_of(k, c)} {c}" for k, c in unm) or "none")
              + (f"; {m['other_unmapped']} more past the first {len(unm)}" if m.get("other_unmapped") else "") + "."]
    types = sorted((m.get("types") or {}).items(), key=lambda kv: (-kv[1], kv[0]))
    if types:
        lines += ["", "| Event ID | Events |", "| --- | --- |"] + [f"| {t} | {c} |" for t, c in types]
    add(lines)
    tl: Counter = Counter()
    for ps, c in m.get("templates") or []:
        tl[fence("".join(x for _, x in normalize([shown(kind, x) for kind, x in ps])))] += c
    if tl:
        add(["", "Templates of the events not recognised (key=value, syslog and free text), with their number of "
                 "events:", "", "~~~"])
        held = held_n = over_t = over_n = 0
        for line, c in sorted(tl.items(), key=lambda kv: (-kv[1], kv[0])):
            row = f"{c}\t{line}"
            if _found(line, banned.values, nms):
                held, held_n = held + 1, held_n + c
            elif over_t or not fits(row + "\n~~~"):
                over_t, over_n = over_t + 1, over_n + c
            else:
                add([row])
        add(["~~~"])
        if m.get("other_templates"):
            add(["", f"Other templates: {m['other_templates']} events past the first {len(tl)}, counted only."])
        if held:
            add(["", f"{held} templates ({held_n} events) withheld: the leak check found a sample value or name in them."])
        if over_t:
            add(["", f"{over_t} more templates ({over_n} events) not shown: the body would pass GitHub's "
                     "65,536-character limit."])


# Separators for the leak check: whitespace, pipes, backticks, and the shape tokens the renderer writes (exactly
# these, so a raw `<name>` in a sample is still looked at).
_SPLIT = re.compile(r"[\s|`]+|<(?:empty|ipv4|ipv6|int(?::\d+)?|float|hex(?::\d+)?|uuid|ts:(?:iso8601|syslog|epoch)"
                    r"|email|url|domain|path:(?:win|unix)|word|words(?::\d+)?|text(?::(?:1-8|9-32|33-128|129\+))?"
                    r"|key(?:#\d+)?|syslog header)>", re.I)


def _candidates(body: str, starts=None):
    """Every run of whole word/punctuation pieces inside each chunk of the body between separators (`_SPLIT`),
    lowercased: a value or name can only appear in a body as one of these. A shape token is never a value, so it
    ends a chunk; each distinct chunk is looked at once. `starts`: only the runs whose first word is in it."""
    out = set()
    for chunk in set(_SPLIT.split(body.lower())):
        pieces = _PIECES.findall(chunk)
        for i in range(len(pieces)):
            if starts is not None and pieces[i] not in starts:
                continue
            run = ""
            for j in range(i, len(pieces)):
                run += pieces[j]
                if len(run) > 200:
                    break
                if len(run) >= 3:
                    out.add(run)
    return out


def _generic(s: str) -> bool:
    """Made only of generic field words (and digits): the vocabulary every body may use. A key in a body has only
    such segments, so a value that happens to equal one ("system", "security") cannot be told from the key."""
    segs = segments(s)
    return bool(segs) and all(seg in keywords() or seg.isdigit() for seg in segs)


class _Names(set):
    """The names a text is checked for, with their first words."""

    def __init__(self, names=()):
        super().__init__(names)
        self.starts = {m.group(0) for m in map(_PIECES.match, self) if m}


class _Either:
    def __init__(self, a, b):
        self.a, self.b = a, b

    def __contains__(self, x):
        return x in self.b or x in self.a


def _checked_names(names) -> set:
    """Real names to look for. A name made only of generic field words (an index called "web") says nothing
    about the source and would match the vocabulary every body uses, so it is not looked for."""
    out = set()
    for n in names:
        n = str(n).strip().lower()
        if len(n) >= 3 and not _generic(n):
            out.add(n)
    return _Names(out)


_LETTERS = re.compile(r"[^\W\d_]+")
# Pure percentages (`0%`, `100%`, `(54%)`) and comma-formatted counts (`100,000`, `1,000`) written by the template.
_TEMPLATE_NUM = re.compile(r"^[^\w]*(?:\d{1,3}%|\d{1,3}(?:,\d{3})+)[^\w]*$")


@functools.lru_cache(maxsize=100_000)
def _vocabulary(c: str) -> bool:
    """The body's own text: no digit (except template percentages/counts), and every run of letters a word the
    template writes or a generic key word (`---`, `<!--`, `limit.`, `(lengths`). Such a run tells nothing about a
    source even when a sample holds it as a value or a name; a run with any other letter (`ñoño`) or a digit is
    still looked for."""
    if any(ch.isdigit() for ch in c):
        return bool(_TEMPLATE_NUM.fullmatch(c))
    return all(w in TEMPLATE_WORDS or w in keywords() for w in _LETTERS.findall(c))


def _found(body: str, vals, nms: set, prose=frozenset()) -> list[str]:
    """`vals`: lowercased values (a set or a ValueSet); `nms`: from `_checked_names`; `prose`: lowercased words the
    body's writer writes itself, not looked for."""
    if isinstance(vals, ValueSet) and isinstance(nms, _Names):
        starts = _Either(vals.starts, nms.starts)
    else:
        starts = None
    cands = {c for c in _candidates(body, starts) if not c.isdigit() and not _vocabulary(c) and c not in prose}
    hits = vals.hits(cands) if isinstance(vals, ValueSet) else (c for c in cands if c in vals)
    found = []
    if any(c not in TEMPLATE_WORDS and not _generic(c) for c in hits):
        found.append("value")
    if not nms.isdisjoint(cands):
        found.append("name")
    return found


def leaks(body: str, values, names: set, pseudonym: str = "") -> list[str]:
    """`pseudonym`: the body's own (an HMAC, not data), left out of the check."""
    vals = values if isinstance(values, ValueSet) else {str(v).strip().lower() for v in values}
    return _found(body.replace(pseudonym, " ") if pseudonym else body, vals, _checked_names(names))


def _withhold(body: str, values, names: set, pseudonym: str) -> str:
    """Replace each line the leak check still finds something in (a renderer defect: samples and templates were
    checked one by one) with a notice, and say how many and where. The rest of the report leaves."""
    vals = values if isinstance(values, ValueSet) else {str(v).strip().lower() for v in values}
    nms = _checked_names(names)
    out, where, part = [], Counter(), "header"
    for line in body.split("\n"):
        if line.startswith("### "):
            part = line[4:].strip().lower()
        elif line.startswith("| ") and part == "header":
            part = "key table"
        if line and _found(line.replace(pseudonym, " "), vals, nms):
            where[part] += 1
            line = "| (withheld) | | |" if line.startswith("|") else "(withheld)"
        elif part == "key table" and not line.startswith("|"):
            part = "notes"
        out.append(line)
    n = sum(where.values())
    note = (f"{n} line{'s' if n != 1 else ''} withheld (" + ", ".join(f"{k} {v}" if v > 1 else k
                                                                    for k, v in sorted(where.items()))
            + "): the leak check found a sample value or name in them.")
    return "\n".join(out).rstrip("\n") + "\n\n" + note + "\n"


def anonymised_body(pseudonym: str, profile: dict, splunk_says: dict | None, values, names: set,
                    extra: set) -> str:
    """`values`: a set, or a ValueSet (which Splunk's own values are added to)."""
    says = _says_values(splunk_says)
    if isinstance(values, ValueSet):
        values.update(says)
    else:
        values = set(values) | says
    body = render(pseudonym, profile, splunk_says, values, names, extra)
    if leaks(body, values, names, pseudonym):
        body = _withhold(body, values, names, pseudonym)
        found = leaks(body, values, names, pseudonym)
        if found:
            raise Blocked(found)
    return body
