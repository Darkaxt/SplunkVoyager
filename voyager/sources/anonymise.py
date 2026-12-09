"""Q3: default-deny anonymiser.

A body carries only: fixed template text, shape tokens from `shape.TOKENS`, numbers (counts and lengths), the
pseudonym, and key names that pass `key_ok` (every segment a generic field-name word, the key not equal to any
value seen). Every other key becomes `<key#N>`. `leaks` then checks the finished body against every value and real
name of the sample; `anonymised_body` refuses (raises `Blocked`) on any hit.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import tempfile
from collections import Counter
from functools import lru_cache
from pathlib import Path

from voyager.sources.shape import token


class Blocked(Exception):
    def __init__(self, categories):
        super().__init__("body blocked: " + ", ".join(categories))
        self.categories = categories


@lru_cache(maxsize=1)
def keywords() -> frozenset:
    words = set()
    for line in (Path(__file__).with_name("keywords.txt")).read_text(encoding="utf-8").splitlines():
        if not line.startswith("#"):
            words.update(w.lower() for w in line.split())
    return frozenset(words)


_KEY_RE = re.compile(r"[A-Za-z_@][A-Za-z0-9_.\-@\[\]]*")
_CAMEL1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL2 = re.compile(r"([A-Z]+)([A-Z][a-z])")


def segments(key: str) -> list[str]:
    s = _CAMEL2.sub(r"\1 \2", _CAMEL1.sub(r"\1 \2", key))
    return [p.lower() for p in re.split(r"[\s_.\-\[\]@]+|(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", s) if p]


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
""".split())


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
        self.db.execute("CREATE TABLE v (s TEXT PRIMARY KEY) WITHOUT ROWID")
        self._buf: list = []

    def add(self, value: str):
        s = str(value).strip().lower()
        if 3 <= len(s) <= 200 and not s.isdigit():
            self._buf.append((s,))
            if len(self._buf) >= 20_000:
                self._flush()

    def update(self, values):
        for v in values:
            self.add(v)

    def _flush(self):
        if self._buf:
            self.db.executemany("INSERT OR IGNORE INTO v VALUES (?)", self._buf)
            self._buf = []

    def __contains__(self, s) -> bool:
        self._flush()
        return self.db.execute("SELECT 1 FROM v WHERE s=?", (str(s).lower(),)).fetchone() is not None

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


def render(pseudonym: str, profile: dict, splunk_says: dict | None, values, names: set, extra: set) -> str:
    banned = _Lookup(values, names)
    name_segs = frozenset(seg for n in names for seg in segments(n) if len(seg) >= 3 and seg not in keywords())
    numbered: dict[str, str] = {}

    def name_of(key):
        if key_ok(key, banned, extra, name_segs):
            return f"`{key}`"
        if key not in numbered:
            numbered[key] = f"<key#{len(numbered) + 1}>"
        return numbered[key]

    ln, li = profile.get("length", {}), profile.get("lines", {})
    out = [f"<!-- splunktego:{pseudonym} -->", f"## Source {pseudonym}", "",
           f"Sample: {profile.get('events', 0)} events"
           + (", up to 10 kept per shape (the counts are of the sample, not of the traffic)" if profile.get("per_shape") else "")
           + ". Formats: "
           + ", ".join(f"{k} {v}" for k, v in sorted(profile.get("formats", {}).items())) + ".",
           f"Length: min {ln.get('min', 0)}, p50 {ln.get('p50', 0)}, p95 {ln.get('p95', 0)}, max {ln.get('max', 0)}."
           f" Lines: min {li.get('min', 0)}, max {li.get('max', 0)}.",
           "Timestamps: " + (_shapes(profile.get("timestamps", {})) or "none") + ".", "",
           "| Key | Seen | Value shapes |", "| --- | --- | --- |"]
    for key, k in profile.get("keys", {}).items():
        out.append(f"| {name_of(key)} | {k['n']} | {_shapes(k['tokens'])} |")
    if profile.get("other_keys"):
        out += ["", f"Other keys: {profile['other_keys']} occurrences of keys past the first {len(profile['keys'])}, not profiled."]
    if splunk_says:
        out += ["", "### Splunk says (not trusted)", "", "| Field | Count | Distinct | Value shapes |",
                "| --- | --- | --- | --- |"]
        for field, f in splunk_says.items():
            vals = f.get("values") or []
            if isinstance(vals, str):
                try:
                    vals = json.loads(vals)
                except ValueError:
                    vals = []
            toks: Counter = Counter()
            for v in vals:
                if isinstance(v, dict):
                    toks[token(str(v.get("value", "")))] += int(v.get("count") or 0)
            for k in ("min", "max"):
                if f.get(k) not in (None, ""):
                    toks[token(str(f[k]))] += 0
            out.append(f"| {name_of(field)} | {int(f.get('count') or 0)} | {int(f.get('distinct_count') or 0)}"
                       f" | {_shapes(dict(toks))} |")
    return "\n".join(out) + "\n"


def _candidates(body: str):
    """Every run of whole word/punctuation pieces inside each whitespace, pipe or backtick separated chunk of the
    body, lowercased: a value or name can only appear in a body as one of these."""
    out = set()
    for chunk in re.split(r"[\s|`]+", body.lower()):
        pieces = re.findall(r"\w+|\W", chunk)
        for i in range(len(pieces)):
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


def _checked_names(names) -> set:
    """Real names to look for. A name made only of generic field words (an index called "web") says nothing
    about the source and would match the vocabulary every body uses, so it is not looked for."""
    out = set()
    for n in names:
        n = str(n).strip().lower()
        if len(n) >= 3 and not _generic(n):
            out.add(n)
    return out


def leaks(body: str, values, names: set) -> list[str]:
    vals = values if isinstance(values, ValueSet) else {str(v).strip().lower() for v in values}
    nms = _checked_names(names)
    found = []
    cands = [c for c in _candidates(body) if not c.isdigit()]
    if any(c in vals for c in cands if c not in TEMPLATE_WORDS and not _generic(c)):
        found.append("value")
    if any(c in nms for c in cands):
        found.append("name")
    return found


def anonymised_body(pseudonym: str, profile: dict, splunk_says: dict | None, values, names: set,
                    extra: set) -> str:
    """`values`: a set, or a ValueSet (which Splunk's own values are added to)."""
    says = _says_values(splunk_says)
    if isinstance(values, ValueSet):
        values.update(says)
    else:
        values = set(values) | says
    body = render(pseudonym, profile, splunk_says, values, names, extra)
    found = leaks(body, values, names)
    if found:
        raise Blocked(found)
    return body
