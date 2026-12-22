"""Linear-time literal indexing and replacement for digest masking.

Builds trigram/bigram substring indexes once per report (or once per masker) so masking scales with
line length rather than lines x values, while preserving byte-identical output and placeholder
numbering with the original per-line scan.
"""
import re
from collections import Counter
from heapq import heappop, heappush

_ASCII_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_UNICODE_FOLD_CHARS = ("\u0130", "\u0131", "\u017f", "\u212a")
_CACHE_MAX = 100_000


def _can_fast_replace(text: str, low_text: str, repl: dict) -> bool:
    if len(low_text) != len(text) or not all(k.isascii() for k in repl):
        return False
    return text.isascii() or not any(ch in text for ch in _UNICODE_FOLD_CHARS)


class _SubstringIndex:
    """Find every indexed literal that occurs as a substring of a target string, in original order."""

    def __init__(self, entries):
        """`entries`: iterable of tuples whose first two items are `(order_idx, literal, ...)`."""
        by_one = {}
        by_two = {}
        long_entries = []
        for ent in entries:
            lit = ent[1]
            n = len(lit)
            if n == 1:
                by_one[lit] = ent
            elif n == 2:
                by_two[lit] = ent
            elif n >= 3:
                long_entries.append(ent)
        by_tri = {}
        if long_entries:
            freq = Counter()
            for ent in long_entries:
                lit = ent[1]
                for tri in {lit[i:i + 3] for i in range(len(lit) - 2)}:
                    freq[tri] += 1
            for ent in long_entries:
                lit = ent[1]
                best_tri = min((lit[i:i + 3] for i in range(len(lit) - 2)), key=freq.__getitem__)
                by_tri.setdefault(best_tri, []).append(ent)
        self.by_one = by_one
        self.by_two = by_two
        self.by_tri = by_tri

    def find(self, text: str) -> list:
        n = len(text)
        found = []
        seen = set()
        if self.by_one:
            by_one = self.by_one
            for ch in set(text):
                ent = by_one.get(ch)
                if ent is not None:
                    found.append(ent)
        if self.by_two and n >= 2:
            by_two = self.by_two
            for i in range(n - 1):
                ent = by_two.get(text[i:i + 2])
                if ent is not None and ent[0] not in seen:
                    seen.add(ent[0])
                    found.append(ent)
        if self.by_tri and n >= 3:
            by_tri = self.by_tri
            for i in range(n - 2):
                bucket = by_tri.get(text[i:i + 3])
                if bucket is not None:
                    for ent in bucket:
                        oid = ent[0]
                        if oid not in seen and ent[1] in text:
                            seen.add(oid)
                            found.append(ent)
        if len(found) > 1:
            found.sort()
        return found


def _ascii_spans(text: str, low_text: str, repl: dict) -> list:
    n = len(text)
    alnum = _ASCII_ALNUM
    spans = []
    for low in repl:
        vlen = len(low)
        pos = low_text.find(low)
        while pos != -1:
            end = pos + vlen
            if (pos == 0 or text[pos - 1] not in alnum) and (end == n or text[end] not in alnum):
                spans.append((pos, -vlen, low, end))
            pos = low_text.find(low, pos + 1)
    if len(spans) > 1:
        spans.sort()
    return spans


def _match_key(matched: str, repl: dict, ordered: list) -> str:
    low = matched.lower()
    if low in repl:
        return low
    for value in ordered:
        if re.fullmatch(re.escape(value), matched, re.I):
            return value
    return low


def replace_values(text: str, low_text: str, repl: dict, soft: set) -> str:
    """Replace standing-alone matches of `repl` in `text`, longest first, keeping soft Windows path segments."""
    if _can_fast_replace(text, low_text, repl):
        spans = _ascii_spans(text, low_text, repl)
        if not spans:
            return text
        out = []
        cur = 0
        for start, _neg_len, low, end in spans:
            if start < cur:
                continue
            if start > cur:
                out.append(text[cur:start])
            if low in soft and start >= 1 and text[start - 1] == "\\" and (start < 2 or text[start - 2] != "\\"):
                out.append(text[start:end])
            else:
                out.append("{" + repl[low] + "}")
            cur = end
        if cur < len(text):
            out.append(text[cur:])
        return "".join(out)
    ordered = sorted(repl, key=lambda v: (-len(v), v))
    rx = re.compile(
        "(?<![A-Za-z0-9])(?:" + "|".join(re.escape(v) for v in ordered) + ")(?![A-Za-z0-9])",
        re.I,
    )

    def sub(m):
        low, i = _match_key(m.group(0), repl, ordered), m.start()
        if low in soft and i >= 1 and text[i - 1] == "\\" and (i < 2 or text[i - 2] != "\\"):
            return m.group(0)
        return "{" + repl[low] + "}"

    return rx.sub(sub, text)


def replace_template(text: str, repl: dict, keep_open: str, keep_close: str) -> tuple[str, list]:
    """Replace standing-alone matches of `repl` in `text` with keep-markers for template()."""
    keep = []
    if not repl:
        return text, keep
    low_text = text.lower()
    if _can_fast_replace(text, low_text, repl):
        spans = _ascii_spans(text, low_text, repl)
        if not spans:
            return text, keep
        out = []
        cur = 0
        for start, _neg_len, low, end in spans:
            if start < cur:
                continue
            if start > cur:
                out.append(text[cur:start])
            keep.append("{" + repl[low] + "}")
            out.append(f"{keep_open}{len(keep) - 1}{keep_close}")
            cur = end
        if cur < len(text):
            out.append(text[cur:])
        return "".join(out), keep
    ordered = sorted(repl, key=lambda v: (-len(v), v))
    rx = re.compile(
        "(?<![A-Za-z0-9])(?:" + "|".join(re.escape(v) for v in ordered) + ")(?![A-Za-z0-9])",
        re.I,
    )

    def mark(m):
        low = _match_key(m.group(0), repl, ordered)
        keep.append("{" + repl[low] + "}")
        return f"{keep_open}{len(keep) - 1}{keep_close}"

    return rx.sub(mark, text), keep


class ValueMasker:
    """Compiled per-report masker implementing _Masker.values() in O(|line|) time."""

    def __init__(self, masker, hosts=(), known=None, firm=None, words=frozenset()):
        self._masker = masker
        self._words = words
        self._cache = {}
        entries = []
        seen = set()
        for low, ph in masker.seed_of.items():
            if low and len(low) >= 3 and not low.isdigit() and low not in seen:
                seen.add(low)
                entries.append((len(entries), low, None, ph, False))
        for low, typ in (firm or {}).items():
            min_len = 2 if typ == "account" else 3
            if len(low) >= min_len and not low.isdigit() and low not in seen:
                seen.add(low)
                entries.append((len(entries), low, typ, None, False))
        for low, typ in (known or {}).items():
            min_len = 2 if typ == "account" else 3
            if len(low) >= min_len and not low.isdigit() and low not in seen:
                seen.add(low)
                entries.append((len(entries), low, typ, None, True))
        for h in hosts:
            hl = str(h or "").strip().lower()
            if (len(hl) >= 3 and not hl.isdigit() and any(c.isalpha() for c in hl)
                    and hl not in words and hl not in seen):
                seen.add(hl)
                entries.append((len(entries), hl, "host", None, True))
        self._index = _SubstringIndex(entries)

    def mask(self, text: str) -> str:
        cached = self._cache.get(text)
        if cached is not None:
            return cached
        from voyager import pivot_graph as pg
        low_text = text.lower()
        repl = {}
        soft = set()
        placeholder = self._masker.placeholder
        for _oid, low, typ, ph, is_soft in self._index.find(low_text):
            repl[low] = ph if ph is not None else placeholder(typ, low)
            if is_soft:
                soft.add(low)
        words = self._words
        for typ, val in sorted(pg.extract(pg.redact(text))):
            vl = val.lower()
            if len(vl) >= 3 and not vl.isdigit() and vl not in repl and vl not in words:
                repl[vl] = placeholder(typ, vl)
                soft.discard(vl)
        result = replace_values(text, low_text, repl, soft) if repl else text
        if len(self._cache) < _CACHE_MAX:
            self._cache[text] = result
        return result


class SeedIndex:
    """Compiled substring index over seed_of for _Masker.template()."""

    def __init__(self, seed_of: dict):
        entries = []
        seen = set()
        for low, ph in seed_of.items():
            if low and low not in seen:
                seen.add(low)
                entries.append((len(entries), low, ph))
        self._index = _SubstringIndex(entries)

    def match(self, lower: str) -> dict:
        return {low: ph for _oid, low, ph in self._index.find(lower)}


def compile_replacer(mapping: dict):
    """Exact sequential longest-first literal replacement. A key that is not in the line can only come into being where
    a replacement text was put, so later keys are looked for again there, never in the whole line each time (#312)."""
    ordered = [(k, mapping[k]) for k in sorted(mapping, key=len, reverse=True) if k]
    if not ordered:
        return lambda s: s
    index = _SubstringIndex([(i, k, v) for i, (k, v) in enumerate(ordered)])
    reach = len(ordered[0][0]) - 1

    def replace(s: str) -> str:
        heap = index.find(s)                        # sorted by order, so already a heap
        seen = {h[0] for h in heap}
        while heap:
            oid, k, v = heappop(heap)
            parts = s.split(k)
            if len(parts) == 1 or k == v:
                continue
            s = v.join(parts)
            if (len(parts) - 1) * (len(v) + 2 * reach) >= len(s):
                found = index.find(s)
            else:
                found, pos = [], 0
                for part in parts[:-1]:
                    pos += len(part)
                    found += index.find(s[max(0, pos - reach):pos + len(v) + reach])
                    pos += len(v)
            for ent in found:
                if ent[0] > oid and ent[0] not in seen:
                    seen.add(ent[0])
                    heappush(heap, ent)
        return s

    return replace
