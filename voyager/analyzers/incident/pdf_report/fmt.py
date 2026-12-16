"""Shared formatting: escaping, UTC times and spans, numbers, truncation, episode links, severity colours."""
from datetime import datetime, timezone
import html
import math


def _e(s):
    return html.escape(str(s if s is not None else ""), quote=True)


def _utc(t, sec=False):
    if t is None:
        return "—"
    try:
        fmt = "%Y-%m-%d %H:%M:%S UTC" if sec else "%Y-%m-%d %H:%M UTC"
        return datetime.fromtimestamp(float(t), timezone.utc).strftime(fmt)
    except (ValueError, OSError, TypeError):
        return "—"


def _utc_short(t):
    if t is None:
        return ""
    try:
        return datetime.fromtimestamp(float(t), timezone.utc).strftime("%m-%d %H:%M")
    except (ValueError, OSError, TypeError):
        return ""


def _utc_span(t0, t1=None, sec=False):
    """Format a UTC timestamp or time window compactly; collapses identical endpoints and shares the date on same-day spans."""
    def _num_t(v):
        if v is None:
            return None
        try:
            f = float(v)
            return None if math.isnan(f) else f
        except (ValueError, TypeError):
            return None

    a, b = _num_t(t0), _num_t(t1)
    if a is None and b is None:
        return "—"
    if a is None:
        return _utc(b, sec)
    if b is None or abs(b - a) < 1.0:
        return _utc(a, sec)
    s0, s1 = _utc(a, sec), _utc(b, sec)
    if s0 == s1:
        return s0
    if s0[:10] == s1[:10]:
        return f"{s0} → {s1[11:]}"
    return f"{s0} → {s1}"


def _span_bounds(items):
    """Return (min_t, max_t) across rows carrying t0/t1/t_logon/t fields (backward-compatible with older snapshots)."""
    lo = hi = None
    for r in (items or ()):
        if not isinstance(r, dict):
            continue
        for k in ("t0", "t1", "t_logon", "t"):
            v = r.get(k)
            if v is None:
                continue
            try:
                f = float(v)
            except (ValueError, TypeError):
                continue
            if not math.isnan(f):
                lo = f if lo is None or f < lo else lo
                hi = f if hi is None or f > hi else hi
    return lo, hi


def _num(n):
    try:
        return f"{int(n):,}"
    except (ValueError, TypeError):
        return str(n or 0)


def _trunc(s, n=80):
    s = str(s or "")
    return (s[:n - 1] + "…") if len(s) > n else s


def _ep_link(eid, cls="pdf-ep-chip", label=None):
    """Clickable internal hyperlink to episode E## in Section 3."""
    e = str(eid or "").strip()
    if not e:
        return ""
    return f'<a class="{cls}" href="#ep-{_e(e)}">{_e(label or e)}</a>'


def _ep_links(eids, cls="pdf-ep-chip"):
    """Render ALL episode references uncollapsed as clickable hyperlinks (deduplicated in order)."""
    seen, out = set(), []
    for eid in (eids or ()):
        s = str(eid or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(_ep_link(s, cls=cls))
    return "".join(out)


_SEV_COL = {"high": "#dc2626", "medium": "#d97706", "low": "#64748b", "hard": "#7c3aed"}
