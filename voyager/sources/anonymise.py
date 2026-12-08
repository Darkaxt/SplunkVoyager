"""Q3: default-deny anonymiser.

A body carries only: fixed template text, shape tokens from `shape.TOKENS`, numbers (counts and lengths), the
pseudonym, and key names that pass `key_ok` (every segment a generic field-name word, the key not equal to any
value seen). Every other key becomes `<key#N>`. `leaks` then checks the finished body against every value and real
name of the sample; `anonymised_body` refuses (raises `Blocked`) on any hit.
"""
from __future__ import annotations

import json
import re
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
word words none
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


def render(pseudonym: str, profile: dict, splunk_says: dict | None, values: set, names: set, extra: set) -> str:
    banned = {v.lower() for v in values} | {n.lower() for n in names}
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
           f"Sample: {profile.get('events', 0)} events. Formats: "
           + ", ".join(f"{k} {v}" for k, v in sorted(profile.get("formats", {}).items())) + ".",
           f"Length: min {ln.get('min', 0)}, p50 {ln.get('p50', 0)}, p95 {ln.get('p95', 0)}, max {ln.get('max', 0)}."
           f" Lines: min {li.get('min', 0)}, max {li.get('max', 0)}.",
           "Timestamps: " + (_shapes(profile.get("timestamps", {})) or "none") + ".", "",
           "| Key | Seen | Value shapes |", "| --- | --- | --- |"]
    for key, k in profile.get("keys", {}).items():
        out.append(f"| {name_of(key)} | {k['n']} | {_shapes(k['tokens'])} |")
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


def leaks(body: str, values: set, names: set) -> list[str]:
    low = body.lower()
    words = set(re.findall(r"\w+", low))

    def hit(s, template_ok):
        s = s.strip().lower()
        if len(s) < 3 or s.isdigit() or (template_ok and s in TEMPLATE_WORDS):
            return False
        return s in words if re.fullmatch(r"\w+", s) else s in low

    found = []
    if any(hit(v, True) for v in values):
        found.append("value")
    if any(hit(n, False) for n in names):
        found.append("name")
    return found


def anonymised_body(pseudonym: str, profile: dict, splunk_says: dict | None, values: set, names: set,
                    extra: set) -> str:
    values = set(values) | _says_values(splunk_says)
    body = render(pseudonym, profile, splunk_says, values, names, extra)
    found = leaks(body, values, names)
    if found:
        raise Blocked(found)
    return body
