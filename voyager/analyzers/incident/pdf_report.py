"""Workspace-powered printable Executive & Technical PDF Report (Release 18.18).

Builds a structured, print-ready HTML report (opened via browser Print / Save as PDF, 100% pure Python +
inline vector SVGs, zero external dependencies) directly from the Workspace snapshot (`snap`) and
Credentials payload (`creds`):

  Cover — Executive title block, period, key entities, KPI tiles, baseline notice
  Index — Clickable Table of Contents with live section item counts (new page)
  1. Executive Summary — Attack Chain structured answer cards as protagonist, priority actions (new page)
  2. Forest to Trees — Vector Entity/Attack Topology SVG (+ optional Live Workspace Canvas capture),
     Multi-Lane Activity Timeline SVG, and Focused Spike & Sudden-Source Mini-Charts with explanations (new page)
  3. Attack Chain & Signal Episodes — Chronological cards with `#ep-E##` anchors & baseline marks (new page)
  4. Credentials found — Prioritized by type (Clear Passwords → API Keys/Tokens/JWTs → Hashes/Redacted) (new page)
  5. Suspicious Logon & Compromised Account Activity — Per-account cross-log actions, targets, rates (new page)
  6. Key Interpreted Events — Full commands with arguments (e.g. curl/execve) + untruncated raw events (new page)
  7. HTTP & Network Payload Analysis — Stage breakdown and matched attack payloads (new page)
  8. Signal Indicators & Investigation Scope — Audit trail of indicators, sources, and criteria (new page)

Security invariant (Y2/L2): clear-text credential values NEVER appear anywhere before
`<h2>Credentials found</h2>`. Any mapped password key appearing in earlier sections or diagrams
is scrubbed to a clean descriptive label (`password (<account>)`, never `K##` references on the graph).
"""
from datetime import datetime, timezone
import html
import math
import re

from voyager.htmlsafe import json_for_script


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


_K_PLACEHOLDER_RE = re.compile(r"^(?:password(?:\s+of\s+.+?)?\s*\(?K\d+\)?|K\d+(?:\s*[·:-].*)?)$", re.I)
_K_IN_LABEL_RE = re.compile(r"\s*\(?\bK\d+\b\)?")


def _is_k_placeholder(val):
    return bool(_K_PLACEHOLDER_RE.match(str(val or "").strip()))


def _protected_entities(snap):
    """Collect known non-credential entity names (accounts, hosts, IPs, domains, URLs, sources) so
    credential scrubbing never corrupts legitimate usernames, hostnames, or endpoints."""
    out = set()
    if not isinstance(snap, dict):
        return out
    for e in (snap.get("entities") or []):
        if not isinstance(e, dict):
            continue
        t = str(e.get("kind") or e.get("typ") or "").lower()
        if t in ("cred", "cred_key"):
            continue
        v = str(e.get("value") or "").strip().lower()
        if v:
            out.add(v)
    for p in ((snap.get("logons") or {}).get("accounts") or []):
        if isinstance(p, dict):
            a = str(p.get("account") or "").strip().lower()
            if a:
                out.add(a)
    for r in ((snap.get("logons") or {}).get("rows") or []):
        if isinstance(r, (list, tuple)):
            for idx in (0, 1):
                if len(r) > idx and r[idx]:
                    out.add(str(r[idx]).strip().lower())
    for sg in (snap.get("sources_graph") or []):
        if isinstance(sg, dict) and sg.get("name"):
            out.add(str(sg["name"]).strip().lower())
    return out


def _make_scrubber(creds, snap=None):
    """Return a single-pass, boundary-aware function that replaces real clear-text credential values
    with a clean descriptive label (NEVER a K## placeholder, NEVER mid-word/endpoint/username substring
    corruption, NEVER cascading replacement text) for all sections BEFORE `<h2>Credentials found</h2>`."""
    from voyager.analyzers.incident import creds as cr
    protected = _protected_entities(snap)
    exact_map = {}
    prose_entries = []  # (val, lbl, case_insensitive)
    for c in (creds or []):
        v = str(c.get("value") or "").strip()
        if not v or c.get("verdict") != "in clear":
            continue
        if len(v) < 4:
            # Never globally replace 1–3 char tokens ("1", "id", "api", "us") across prose/endpoints/usernames
            continue
        acc = str(c.get("account") or "").strip()
        lbl = f"password ({acc})" if acc and acc.lower() != "not named" else "[redacted password]"
        exact_map.setdefault(v, lbl)
        if v.lower() in protected:
            # Do not overwrite a known account/host/endpoint name with a password label in prose
            continue
        pq_code = c.get("quality") or cr.password_quality(v, verd=cr.CLEAR).get("code") or ""
        # Only allow case-insensitive prose matching for longer, non-identifier-like secrets (>=6 chars)
        ci = len(v) >= 6 and pq_code not in ("identifier_like",) and not (v.isascii() and (v.islower() or v.isdigit()))
        prose_entries.append((v, lbl, ci))

    if not exact_map and not prose_entries:
        return lambda s: str(s or "")

    prose_entries.sort(key=lambda it: -len(it[0]))
    pat_parts = []
    lookup_exact = {}
    lookup_ci = {}
    for val, lbl, ci in prose_entries:
        left = r"(?<![A-Za-z0-9_./-])" if val[0].isalnum() else ""
        right = r"(?![A-Za-z0-9_/-]|\.[A-Za-z0-9])" if val[-1].isalnum() else ""
        esc = re.escape(val)
        if ci:
            pat_parts.append(f"{left}(?i:{esc}){right}")
            lookup_ci.setdefault(val.lower(), lbl)
        else:
            pat_parts.append(f"{left}{esc}{right}")
            lookup_exact.setdefault(val, lbl)

    rx = re.compile("|".join(pat_parts)) if pat_parts else None

    def scrub(text):
        out = str(text or "")
        if not out:
            return out
        stripped = out.strip()
        if stripped in exact_map and stripped.lower() not in protected:
            return exact_map[stripped]
        if rx is None:
            return out
        return rx.sub(lambda m: lookup_exact.get(m.group(0)) or lookup_ci.get(m.group(0).lower(), m.group(0)), out)

    return scrub


# ── Vector Visuals (Razor-Sharp Print SVGs) ────────────────────────────────────

_NODE_COL = {
    "key": "#0284c7",
    "account": "#db2777",
    "host": "#0f766e",
    "ip": "#2563eb",
    "domain": "#4f46e5",
    "url": "#7c3aed",
    "cred": "#9333ea",
    "cred_key": "#9333ea",
    "source": "#475569",
    "other": "#64748b",
}
_SEV_COL = {"high": "#dc2626", "medium": "#d97706", "low": "#64748b", "hard": "#7c3aed"}


_SRC_PALETTE = (
    "#0284c7", "#7c3aed", "#059669", "#d97706",
    "#db2777", "#4f46e5", "#0891b2", "#ea580c",
)


def _src_color(src_name):
    s = str(src_name or "")
    h = 0
    for ch in s:
        h = (h * 33 + ord(ch)) & 0xFFFFFFFF
    return _SRC_PALETTE[h % len(_SRC_PALETTE)]


def _convex_hull(pts):
    """Andrew's monotone chain 2D convex hull of [(x, y), ...]."""
    uniq = sorted({(round(p[0], 2), round(p[1], 2)) for p in pts})
    if len(uniq) <= 2:
        return uniq

    def cross(o, a, b):
        return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])

    lower, upper = [], []
    for p in uniq:
        while len(lower) >= 2 and cross(lower[-2], lower[-1], p) <= 0:
            lower.pop()
        lower.append(p)
    for p in reversed(uniq):
        while len(upper) >= 2 and cross(upper[-2], upper[-1], p) <= 0:
            upper.pop()
        upper.append(p)
    return lower[:-1] + upper[:-1]


def _source_area_path(pts, pad=40.0):
    """Build a smooth rounded SVG path enclosing `pts` with padding `pad`."""
    if not pts:
        return "", (0.0, 0.0)
    if len(pts) == 1:
        x, y = pts[0]
        r = pad
        d = (f"M {x - r:.1f} {y:.1f} A {r:.1f} {r:.1f} 0 1 0 {x + r:.1f} {y:.1f} "
             f"A {r:.1f} {r:.1f} 0 1 0 {x - r:.1f} {y:.1f} Z")
        return d, (x - r + 6.0, y - r - 6.0)
    if len(pts) == 2:
        (x1, y1), (x2, y2) = pts[0], pts[1]
        dx, dy = x2 - x1, y2 - y1
        dist = math.hypot(dx, dy)
        if dist < 1.0:
            return _source_area_path([pts[0]], pad=pad)
        nx, ny = -dy / dist * pad, dx / dist * pad
        ux, uy = dx / dist * pad, dy / dist * pad
        # Smooth stadium/capsule using 2 semicircles
        a1 = (x1 + nx, y1 + ny)
        a2 = (x2 + nx, y2 + ny)
        b2 = (x2 - nx, y2 - ny)
        b1 = (x1 - nx, y1 - ny)
        d = (f"M {a1[0]:.1f} {a1[1]:.1f} L {a2[0]:.1f} {a2[1]:.1f} "
             f"A {pad:.1f} {pad:.1f} 0 0 1 {b2[0]:.1f} {b2[1]:.1f} "
             f"L {b1[0]:.1f} {b1[1]:.1f} "
             f"A {pad:.1f} {pad:.1f} 0 0 1 {a1[0]:.1f} {a1[1]:.1f} Z")
        top_x = min(x1, x2) - pad * 0.55
        top_y = min(y1, y2) - pad - 6.0
        return d, (top_x, top_y)
    hull = _convex_hull(pts)
    if len(hull) < 3:
        return _source_area_path(hull, pad=pad)
    cx = sum(p[0] for p in hull) / len(hull)
    cy = sum(p[1] for p in hull) / len(hull)
    exp = []
    for px, py in hull:
        dx, dy = px - cx, py - cy
        d_len = max(1.0, math.hypot(dx, dy))
        exp.append((px + (dx / d_len) * pad, py + (dy / d_len) * pad))
    # Smooth closed quadratic spline through edge midpoints
    n = len(exp)
    mids = [((exp[i][0] + exp[(i + 1) % n][0]) / 2.0, (exp[i][1] + exp[(i + 1) % n][1]) / 2.0) for i in range(n)]
    segs = [f"M {mids[-1][0]:.1f} {mids[-1][1]:.1f}"]
    for i in range(n):
        segs.append(f"Q {exp[i][0]:.1f} {exp[i][1]:.1f} {mids[i][0]:.1f} {mids[i][1]:.1f}")
    segs.append("Z")
    min_x = min(p[0] for p in exp)
    min_y = min(p[1] for p in exp)
    return " ".join(segs), (min_x + 12.0, min_y - 4.0)


def _group_source_clusters(nodes, pos, max_dist=340.0):
    """Group nodes by their primary log source (`n['src']`), splitting spatially distant groups so
    each shaded log-source area tightly hugs its nearby cluster rather than stretching across the map."""
    by_src = {}
    for n in nodes:
        src = str(n.get("src") or "").strip()
        if not src or n["id"] not in pos:
            continue
        by_src.setdefault(src, []).append(n)
    clusters = []
    for src, grp in sorted(by_src.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        # Spatial connected components within `max_dist`
        rem = list(grp)
        while rem:
            seed = rem.pop(0)
            cl = [seed]
            changed = True
            while changed:
                changed = False
                still = []
                for cand in rem:
                    px, py = pos[cand["id"]]
                    if any(math.hypot(px - pos[m["id"]][0], py - pos[m["id"]][1]) <= max_dist for m in cl):
                        cl.append(cand)
                        changed = True
                    else:
                        still.append(cand)
                rem = still
            if len(cl) >= 2:
                clusters.append((src, cl))
    # Also include 1-node clusters only if a source has exclusively 1 node in the graph and no multi-node area
    covered_srcs = {s for s, _ in clusters}
    for src, grp in sorted(by_src.items()):
        if src not in covered_srcs and len(grp) == 1:
            clusters.append((src, grp))
    return clusters


def _compact_components_py(nodes, edges, pos, gap=64.0):
    """Dock disconnected components tightly beside/below the main cluster so stray islands never
    leave huge empty margins in the SVG viewBox."""
    if len(nodes) <= 1:
        return pos
    adj = {n["id"]: set() for n in nodes}
    for e in edges:
        if e["from"] in adj and e["to"] in adj:
            adj[e["from"]].add(e["to"])
            adj[e["to"]].add(e["from"])
    seen, comps = set(), []
    for n in nodes:
        nid = n["id"]
        if nid in seen or nid not in pos:
            continue
        comp, q = [], [nid]
        seen.add(nid)
        while q:
            u = q.pop(0)
            comp.append(u)
            for v in sorted(adj.get(u, ())):
                if v not in seen and v in pos:
                    seen.add(v)
                    q.append(v)
        comps.append(comp)
    if len(comps) <= 1:
        return pos
    comps.sort(key=lambda c: -len(c))
    out = dict(pos)

    def bbox(comp):
        xs = [out[nid][0] for nid in comp]
        ys = [out[nid][1] for nid in comp]
        return min(xs), min(ys), max(xs), max(ys)

    m0, m1, m2, m3 = bbox(comps[0])
    main_w = max(140.0, m2 - m0)
    main_h = max(120.0, m3 - m1)
    # Place secondary components neatly along the right side (or underneath if already very wide)
    dock_right = main_w <= main_h * 1.65
    cur_x = m2 + gap + 55.0 if dock_right else m0
    cur_y = m1 if dock_right else m3 + gap + 50.0
    row_h = 0.0
    col_w = 0.0
    for comp in comps[1:]:
        x0, y0, x1, y1 = bbox(comp)
        cw = max(80.0, x1 - x0)
        ch = max(70.0, y1 - y0)
        if dock_right:
            if cur_y > m1 and (cur_y + ch) > (m3 + 60.0):
                cur_x += col_w + gap + 55.0
                cur_y = m1
                col_w = 0.0
            dx, dy = cur_x - x0, cur_y - y0
            for nid in comp:
                out[nid] = (out[nid][0] + dx, out[nid][1] + dy)
            cur_y += ch + gap + 50.0
            col_w = max(col_w, cw)
        else:
            if cur_x > m0 and (cur_x + cw) > (m2 + 60.0):
                cur_x = m0
                cur_y += row_h + gap + 50.0
                row_h = 0.0
            dx, dy = cur_x - x0, cur_y - y0
            for nid in comp:
                out[nid] = (out[nid][0] + dx, out[nid][1] + dy)
            cur_x += cw + gap + 55.0
            row_h = max(row_h, ch)
    return out


def _build_pdf_graph_data(snap, scrub, positions=None):
    """Build the exact same graph nodes & edges as `workspace.js:buildGraph()` (with identical node IDs so
    saved `voyager-ws-pos-v3-<slug>` coordinates match 1-to-1), scrubbing clear secrets and NEVER emitting
    any K## placeholder nodes or labels."""
    sev_ord = {"high": 0, "medium": 1, "low": 2}
    nodes = {}
    key_id_of = {}
    src_weights = {}

    def bump_src(nid, sources, w=1):
        if not nid or not sources:
            return
        d = src_weights.setdefault(nid, {})
        for s in sources:
            ss = str(s or "").strip()
            if ss:
                d[ss] = d.get(ss, 0) + max(1, int(w or 1))

    def add_node(nid, layer, typ, label, sev="low", is_key=False):
        if not label or _is_k_placeholder(label):
            return None
        # Only scrub credential/key node labels; never mutate host, account, IP, domain, URL, or source names
        raw_lbl = scrub(label) if typ in ("cred", "cred_key", "key") or is_key else str(label)
        safe_lbl = _K_IN_LABEL_RE.sub("", raw_lbl).strip()
        if not safe_lbl or _is_k_placeholder(safe_lbl):
            return None
        cur = nodes.get(nid)
        if cur is None:
            nodes[nid] = {
                "id": nid, "layer": layer, "typ": typ, "label": safe_lbl,
                "sev": sev or "low", "is_key": bool(is_key), "deg": 0, "src": "",
            }
        else:
            cur["is_key"] = cur["is_key"] or bool(is_key)
            if sev_ord.get(sev, 2) < sev_ord.get(cur["sev"], 2):
                cur["sev"] = sev
        if typ == "source":
            bump_src(nid, [safe_lbl], 5)
        return nid

    # 1. Mapped Key Entities (exact same IDs: "key:" + low) + entity source lookup
    ent_sources = {}
    for e in (snap.get("entities") or []):
        raw_v = str(e.get("value") or "").strip()
        if not raw_v or _is_k_placeholder(raw_v):
            continue
        low = raw_v.lower()
        if e.get("sources"):
            ent_sources.setdefault(low, []).extend(e.get("sources") or [])
        if not e.get("key"):
            continue
        nid = "key:" + low
        typ = str(e.get("kind") or e.get("typ") or "key").lower()
        if add_node(nid, "key", typ, raw_v, sev=e.get("sev") or "low", is_key=True):
            key_id_of[low] = nid
            bump_src(nid, e.get("sources") or [], 1)

    def ensure_node(typ, val, sev="low"):
        raw = str(val or "").strip()
        if not raw or _is_k_placeholder(raw):
            return None
        t = str(typ or "other").lower()
        if t == "cred":
            return None
        low = raw.lower()
        if t == "cred_key" or (t != "source" and low in key_id_of):
            kid = key_id_of.get(low)
            if kid and kid in nodes:
                if sev_ord.get(sev, 2) < sev_ord.get(nodes[kid]["sev"], 2):
                    nodes[kid]["sev"] = sev
                return kid
            # If cred_key wasn't in key_id_of (e.g. legacy), still create concrete cred node without K##
            return add_node("key:" + low, "key", "cred", raw, sev=sev, is_key=True)
        if t == "source":
            return add_node("src:" + raw, "source", "source", raw, sev=sev, is_key=False)
        nid = add_node("ent:" + t + ":" + low, "entity", t, raw, sev=sev, is_key=False)
        if nid and low in ent_sources:
            bump_src(nid, ent_sources[low], 1)
        return nid

    # 2. Relevant semantic relations (exact same priority as workspace.js)
    rels = [r for r in (snap.get("relations") or []) if r.get("relevant") or r.get("hard") or r.get("sev") in ("high", "medium")]
    if not rels:
        rels = list(snap.get("relations") or [])[:30]

    edges = []
    seen_e = set()
    for r in rels:
        a = ensure_node(r.get("from_typ"), r.get("from_val"), sev=r.get("sev") or "low")
        b = ensure_node(r.get("to_typ"), r.get("to_val"), sev=r.get("sev") or "low")
        if not a or not b or a == b:
            continue
        lbl = _K_IN_LABEL_RE.sub("", scrub(r.get("label") or "")).strip()
        sev = "hard" if r.get("hard") else (r.get("sev") or "low")
        ek = (a, b, sev, lbl.lower())
        if ek in seen_e:
            continue
        seen_e.add(ek)
        nodes[a]["deg"] += 1
        nodes[b]["deg"] += 1
        r_srcs = [str(s).strip() for s in (r.get("sources") or []) if str(s or "").strip()]
        w = max(1, min(10, int(r.get("count") or 1)))
        bump_src(a, r_srcs, w)
        bump_src(b, r_srcs, w)
        edges.append({
            "from": a, "to": b, "sev": sev, "hard": bool(r.get("hard")),
            "cat": str(r.get("cat") or ""), "label": lbl, "count": int(r.get("count") or 1),
            "sources": r_srcs[:4],
        })

    # Assign each node its primary log source (highest weighted source) for Log Source Area shading
    for nid, n in nodes.items():
        sw = src_weights.get(nid)
        if sw:
            n["src"] = max(sw.items(), key=lambda kv: (kv[1], kv[0]))[0]

    # Keep up to 48 highest-signal nodes (matches web workspace density cleanly)
    keep_list = sorted(nodes.values(), key=lambda n: (not n["is_key"], sev_ord.get(n["sev"], 2), -n["deg"], n["label"]))[:48]
    keep_ids = {n["id"] for n in keep_list}
    edges = [e for e in edges if e["from"] in keep_ids and e["to"] in keep_ids][:80]
    py_pos = _layout_force_py(keep_list, edges)
    if isinstance(positions, dict) and positions:
        matched = {}
        for n in keep_list:
            p = positions.get(n["id"])
            if isinstance(p, dict):
                try:
                    x, y = float(p.get("x")), float(p.get("y"))
                    if math.isfinite(x) and math.isfinite(y):
                        matched[n["id"]] = (x, y)
                except (TypeError, ValueError):
                    pass
        if len(matched) >= max(1, len(keep_list) // 2):
            cx0 = sum(p[0] for p in matched.values()) / len(matched)
            cy0 = sum(p[1] for p in matched.values()) / len(matched)
            miss = 0
            merged = {}
            for n in keep_list:
                if n["id"] in matched:
                    merged[n["id"]] = matched[n["id"]]
                else:
                    ang = miss * 1.1
                    merged[n["id"]] = (cx0 + 120.0 * math.cos(ang), cy0 + 120.0 * math.sin(ang))
                    miss += 1
            py_pos = _compact_components_py(keep_list, edges, merged, gap=62.0)
    for n in keep_list:
        px, py = py_pos.get(n["id"], (0.0, 0.0))
        n["x"], n["y"] = round(px, 1), round(py, 1)
    raw_chains = (snap.get("assessment") or {}).get("chains") or {}
    graph_chains = {
        "anchor": raw_chains.get("anchor"),
        "paths": [
            {k: v for k, v in p.items() if k != "cred_refs"}
            for p in (raw_chains.get("paths") or [])
            if p.get("status") in ("confirmed", "plausible") and (p.get("hops") or [])
        ][:12],
    } if raw_chains.get("anchor") else {}
    return {"nodes": keep_list, "edges": edges, "chains": graph_chains}


def _layout_force_py(nodes, edges):
    """Deterministic component-aware Force-Directed layout matching workspace.js:runLayout('force')
    with gentle same-source clustering and compact component docking (never leaves empty corners!)."""
    if not nodes:
        return {}
    adj = {n["id"]: set() for n in nodes}
    for e in edges:
        if e["from"] in adj and e["to"] in adj:
            adj[e["from"]].add(e["to"])
            adj[e["to"]].add(e["from"])
    seen, comps = set(), []
    for n in nodes:
        if n["id"] in seen:
            continue
        comp, q = [], [n["id"]]
        seen.add(n["id"])
        while q:
            u = q.pop(0)
            comp.append(u)
            for v in sorted(adj.get(u, ())):
                if v not in seen:
                    seen.add(v)
                    q.append(v)
        comps.append(comp)
    comps.sort(key=lambda c: -len(c))
    by_id = {n["id"]: n for n in nodes}

    pos = {}
    for comp in comps:
        k = len(comp)
        rad = max(55.0, min(190.0, k * 18.0))
        local = {}
        # Place key/highest-degree node at center, rest on ring grouped by primary source
        comp_sorted = sorted(comp, key=lambda nid: (not by_id[nid]["is_key"], by_id[nid].get("src") or "", -by_id[nid]["deg"], nid))
        for i, nid in enumerate(comp_sorted):
            if i == 0 and k > 2:
                local[nid] = [0.0, 0.0]
            else:
                ang = (2.0 * math.pi * i) / max(1, k - (1 if k > 2 else 0))
                local[nid] = [rad * math.cos(ang), rad * math.sin(ang)]
        # Lightweight force iterations inside this component
        if k > 1:
            comp_edges = [e for e in edges if e["from"] in local and e["to"] in local]
            ideal = 112.0
            for it in range(60):
                disp = {nid: [0.0, 0.0] for nid in comp}
                for i in range(k):
                    u = comp[i]
                    ux, uy = local[u]
                    usrc = by_id[u].get("src") or ""
                    for j in range(i + 1, k):
                        v = comp[j]
                        dx, dy = ux - local[v][0], uy - local[v][1]
                        d = max(12.0, math.hypot(dx, dy))
                        rep = (ideal * ideal) / d
                        fx, fy = (dx / d) * rep, (dy / d) * rep
                        disp[u][0] += fx
                        disp[u][1] += fy
                        disp[v][0] -= fx
                        disp[v][1] -= fy
                        # Gentle same-source cohesion so nodes from one log source cluster together
                        if usrc and usrc == (by_id[v].get("src") or "") and d > ideal * 0.85:
                            pull = (d - ideal * 0.85) * 0.14
                            disp[u][0] -= (dx / d) * pull
                            disp[u][1] -= (dy / d) * pull
                            disp[v][0] += (dx / d) * pull
                            disp[v][1] += (dy / d) * pull
                for e in comp_edges:
                    u, v = e["from"], e["to"]
                    dx, dy = local[v][0] - local[u][0], local[v][1] - local[u][1]
                    d = max(12.0, math.hypot(dx, dy))
                    att = (d * d) / ideal * 0.48
                    fx, fy = (dx / d) * att, (dy / d) * att
                    disp[u][0] += fx
                    disp[u][1] += fy
                    disp[v][0] -= fx
                    disp[v][1] -= fy
                temp = max(4.0, 42.0 * (1.0 - it / 60.0))
                for nid in comp:
                    dx, dy = disp[nid]
                    d = max(1.0, math.hypot(dx, dy))
                    step = min(d, temp)
                    local[nid][0] += (dx / d) * step * 0.6
                    local[nid][1] += (dy / d) * step * 0.6
        # Orient wide horizontally for landscape PDF fit
        xs = [p[0] for p in local.values()]
        ys = [p[1] for p in local.values()]
        if (max(ys) - min(ys)) > (max(xs) - min(xs)) * 1.15:
            for nid in comp:
                lx, ly = local[nid]
                local[nid] = [ly, -lx]
        for nid, (lx, ly) in local.items():
            pos[nid] = (lx, ly)
    return _compact_components_py(nodes, edges, pos, gap=62.0)


def _render_graph_svg(graph_data):
    """Render a crisp Force-Directed Maltego Vector SVG directly from `graph_data` with shaded
    Log Source Areas (convex hull zones + source label pills), compacted disconnected components,
    and ZERO K## nodes."""
    nodes = graph_data.get("nodes") or []
    edges = graph_data.get("edges") or []
    if not nodes:
        return '<div class="pdf-empty">No linked entity graph relationships recorded for this investigation.</div>'

    pos = {n["id"]: (float(n.get("x", 0.0)), float(n.get("y", 0.0))) for n in nodes}
    if all(p == (0.0, 0.0) for p in pos.values()):
        pos = _layout_force_py(nodes, edges)
    else:
        pos = _compact_components_py(nodes, edges, pos, gap=62.0)

    xs = [p[0] for p in pos.values()]
    ys = [p[1] for p in pos.values()]
    pad_x, pad_y = 92.0, 68.0
    vx0, vy0 = min(xs) - pad_x, min(ys) - pad_y
    vw = max(560.0, (max(xs) - min(xs)) + pad_x * 2)
    vh = max(280.0, (max(ys) - min(ys)) + pad_y * 2)
    sc = max(1.0, min(1.65, vw / 920.0))

    parts = [
        f'<svg class="pdf-svg" viewBox="{vx0:.1f} {vy0:.1f} {vw:.1f} {vh:.1f}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Entity Relationship Graph">',
        '<defs>',
        '<marker id="arr-high" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626"/></marker>',
        '<marker id="arr-medium" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#d97706"/></marker>',
        '<marker id="arr-hard" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#7c3aed"/></marker>',
        '<marker id="arr-low" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/></marker>',
        '</defs>',
        f'<rect x="{vx0:.1f}" y="{vy0:.1f}" width="{vw:.1f}" height="{vh:.1f}" rx="10" fill="#f8fafc" stroke="#cbd5e1"/>',
    ]

    # 1. Log Source Areas (shaded convex-hull clusters + source label pills behind edges & nodes)
    clusters = _group_source_clusters(nodes, pos)
    for src, cl in clusters:
        cpts = [pos[n["id"]] for n in cl]
        path_d, (lx, ly) = _source_area_path(cpts, pad=36.0 * sc)
        if not path_d:
            continue
        col = _src_color(src)
        parts.append(
            f'<g class="pdf-src-area" data-source="{_e(src)}">'
            f'<path d="{path_d}" fill="{col}" fill-opacity="0.08" stroke="{col}" stroke-opacity="0.52" '
            f'stroke-width="{1.3 * sc:.2f}" stroke-dasharray="{6 * sc:.1f},{4 * sc:.1f}"/>'
        )
        s_lbl = _trunc(src, 34)
        fs = 8.6 * sc
        pw = max(56.0 * sc, len(s_lbl) * (fs * 0.56) + 12.0 * sc)
        ph = 15.0 * sc
        px = max(vx0 + 8.0, min(vx0 + vw - pw - 8.0, lx))
        py = max(vy0 + 8.0, ly - ph * 0.5)
        parts.append(
            f'<rect x="{px:.1f}" y="{py:.1f}" width="{pw:.1f}" height="{ph:.1f}" rx="{4 * sc:.1f}" '
            f'fill="#ffffff" fill-opacity="0.93" stroke="{col}" stroke-width="{0.9 * sc:.2f}"/>'
            f'<text x="{px + 6 * sc:.1f}" y="{py + ph * 0.72:.1f}" font-size="{fs:.1f}" '
            f'font-family="ui-monospace,monospace" font-weight="700" fill="{col}">{_e(s_lbl)}</text>'
            '</g>'
        )

    # 2. Bundle parallel edges between same unordered pair with gentle curve offsets
    pair_cnt = {}
    for e in edges:
        pk = tuple(sorted((e["from"], e["to"])))
        pair_cnt[pk] = pair_cnt.get(pk, 0) + 1
    pair_seen = {}
    for e in edges:
        x1, y1 = pos[e["from"]]
        x2, y2 = pos[e["to"]]
        dx, dy = x2 - x1, y2 - y1
        dist = max(1.0, math.hypot(dx, dy))
        pad = 18.0 * sc
        sx, sy = x1 + (dx / dist) * pad, y1 + (dy / dist) * pad
        tx, ty = x2 - (dx / dist) * pad, y2 - (dy / dist) * pad
        pk = tuple(sorted((e["from"], e["to"])))
        idx_p = pair_seen.get(pk, 0)
        pair_seen[pk] = idx_p + 1
        tot_p = pair_cnt[pk]
        off = (idx_p - (tot_p - 1) / 2.0) * 28.0 * sc if tot_p > 1 else 0.0
        nx, ny = -dy / dist, dx / dist
        cx, cy = (sx + tx) / 2.0 + nx * off, (sy + ty) / 2.0 + ny * off
        sev = e["sev"]
        col = _SEV_COL.get(sev, "#94a3b8")
        sw = (2.5 if sev in ("high", "hard") else (1.8 if sev == "medium" else 1.2)) * sc
        dash = f' stroke-dasharray="{5 * sc:.1f},{3 * sc:.1f}"' if sev == "low" else ""
        mk = f' marker-end="url(#arr-{sev})"'
        parts.append(f'<path d="M {sx:.1f} {sy:.1f} Q {cx:.1f} {cy:.1f} {tx:.1f} {ty:.1f}" '
                     f'fill="none" stroke="{col}" stroke-width="{sw:.2f}" opacity="0.88"{dash}{mk}/>')
        if e["label"] and sev in ("high", "hard", "medium"):
            lx, ly = (sx + 2 * cx + tx) / 4.0, (sy + 2 * cy + ty) / 4.0
            lbl = _trunc(e["label"], 28)
            fs_e = 8.5 * sc
            tw = min(165 * sc, max(44 * sc, len(lbl) * (fs_e * 0.6) + 10 * sc))
            eh = 15.0 * sc
            parts.append(f'<rect x="{lx - tw/2:.1f}" y="{ly - eh/2:.1f}" width="{tw:.1f}" height="{eh:.1f}" rx="{3 * sc:.1f}" '
                         f'fill="#ffffff" stroke="{col}" stroke-width="{0.75 * sc:.2f}" opacity="0.96"/>')
            parts.append(f'<text x="{lx:.1f}" y="{ly + fs_e * 0.32:.1f}" text-anchor="middle" font-size="{fs_e:.1f}" '
                         f'font-weight="600" fill="{col}">{_e(lbl)}</text>')

    # 3. Entity Nodes
    for n in nodes:
        x, y = pos[n["id"]]
        fill = _NODE_COL.get(n["typ"], "#475569")
        r = (15.0 if n["is_key"] else 11.0) * sc
        ring = _SEV_COL.get(n["sev"], fill) if n["sev"] in ("high", "medium") else "#ffffff"
        if n["is_key"]:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r + 4 * sc:.1f}" fill="none" stroke="{fill}" stroke-width="{1.2 * sc:.2f}" opacity="0.45"/>')
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r:.1f}" fill="{fill}" stroke="{ring}" '
                     f'stroke-width="{(2.5 if n["is_key"] else 1.8) * sc:.2f}"/>')
        badge_txt = {"account": "U", "host": "H", "ip": "IP", "domain": "D", "cred": "🔑", "key": "★", "source": "S"}.get(n["typ"], "E")
        parts.append(f'<text x="{x:.1f}" y="{y + 3.4 * sc:.1f}" text-anchor="middle" font-size="{9.0 * sc:.1f}" font-weight="700" '
                     f'fill="#ffffff">{badge_txt}</text>')
        lbl = _trunc(n["label"], 30)
        parts.append(f'<text x="{x:.1f}" y="{y + r + 13.5 * sc:.1f}" text-anchor="middle" font-size="{10.0 * sc:.1f}" '
                     f'font-weight="{"700" if n["is_key"] else "600"}" fill="#0f172a">{_e(lbl)}</text>')

    # 4. Time-Consistent Compromise Chain Overlay (Main Anchor -> Reached Compromised/At-Risk Targets)
    chains = graph_data.get("chains") or {}
    anchor = chains.get("anchor") or {}
    reached = [p for p in (chains.get("paths") or []) if p.get("status") in ("confirmed", "plausible") and (p.get("hops") or [])]
    if anchor and reached:
        pos_by_low = {str(n["label"]).lower(): pos[n["id"]] for n in nodes if n["id"] in pos}

        def _cpos(nid, lbl):
            if nid in pos:
                return pos[nid]
            return pos_by_low.get(str(lbl or "").lower())

        parts.append('<g class="pdf-chain-overlay">')
        apos = _cpos(anchor.get("id"), anchor.get("label"))
        if apos:
            ax, ay = apos
            ar = 22.0 * sc
            parts.append(f'<circle cx="{ax:.1f}" cy="{ay:.1f}" r="{ar:.1f}" fill="none" stroke="#e11d48" '
                         f'stroke-width="{2.0 * sc:.2f}" stroke-dasharray="{4 * sc:.1f},{3 * sc:.1f}"/>')
            aw = 76.0 * sc
            ah = 13.5 * sc
            parts.append(f'<rect x="{ax - aw/2:.1f}" y="{ay - ar - ah - 3 * sc:.1f}" width="{aw:.1f}" height="{ah:.1f}" '
                         f'rx="{3.5 * sc:.1f}" fill="#881337" stroke="#fb7185" stroke-width="{0.8 * sc:.2f}"/>')
            parts.append(f'<text x="{ax:.1f}" y="{ay - ar - ah * 0.28 - 3 * sc:.1f}" text-anchor="middle" '
                         f'font-size="{7.8 * sc:.1f}" font-family="ui-monospace,monospace" font-weight="700" fill="#ffe4e6">★ MAIN ANCHOR</text>')
        seen_hops = set()
        for cp in reached[:8]:
            is_hi = cp.get("status") == "confirmed" or cp.get("likelihood") == "high"
            col = "#e11d48" if is_hi else "#d97706"
            for idx_h, h in enumerate(cp.get("hops") or [], 1):
                u_p = _cpos(h.get("from_id"), h.get("from"))
                v_p = _cpos(h.get("to_id"), h.get("to"))
                if not u_p or not v_p:
                    continue
                hk = (round(u_p[0], 1), round(u_p[1], 1), round(v_p[0], 1), round(v_p[1], 1))
                if hk in seen_hops:
                    continue
                seen_hops.add(hk)
                x1, y1 = u_p
                x2, y2 = v_p
                dx, dy = x2 - x1, y2 - y1
                dist = max(1.0, math.hypot(dx, dy))
                pad = 19.0 * sc
                sx, sy = x1 + (dx / dist) * pad, y1 + (dy / dist) * pad
                tx, ty = x2 - (dx / dist) * pad, y2 - (dy / dist) * pad
                off = 22.0 * sc
                cx, cy = (sx + tx) / 2.0 + (-dy / dist) * off, (sy + ty) / 2.0 + (dx / dist) * off
                parts.append(f'<path d="M {sx:.1f} {sy:.1f} Q {cx:.1f} {cy:.1f} {tx:.1f} {ty:.1f}" fill="none" '
                             f'stroke="{col}" stroke-width="{2.6 * sc:.2f}" stroke-dasharray="{7 * sc:.1f},{4 * sc:.1f}" '
                             f'opacity="0.92" marker-end="url(#arr-{"high" if is_hi else "medium"})"/>')
                mx, my = (sx + 2 * cx + tx) / 4.0, (sy + 2 * cy + ty) / 4.0
                parts.append(f'<circle cx="{mx:.1f}" cy="{my:.1f}" r="{7.2 * sc:.1f}" fill="{col}" stroke="#ffffff" stroke-width="{1.2 * sc:.2f}"/>')
                parts.append(f'<text x="{mx:.1f}" y="{my + 2.8 * sc:.1f}" text-anchor="middle" font-size="{8.2 * sc:.1f}" '
                             f'font-family="ui-monospace,monospace" font-weight="700" fill="#ffffff">{idx_h}</text>')
            t_p = _cpos(cp.get("target_id"), cp.get("target"))
            if t_p:
                tx, ty = t_p
                pill = f'⛓ {int(cp.get("hop_count") or len(cp.get("hops") or ()))}h · {cp.get("status_text") or "linked"}'
                pw = max(48.0 * sc, len(pill) * 5.0 * sc + 10.0 * sc)
                ph = 13.5 * sc
                parts.append(f'<rect x="{tx - pw/2:.1f}" y="{ty - 22 * sc - ph:.1f}" width="{pw:.1f}" height="{ph:.1f}" '
                             f'rx="{3.5 * sc:.1f}" fill="{"#9f1239" if is_hi else "#92400e"}" stroke="{col}" stroke-width="{0.9 * sc:.2f}"/>')
                parts.append(f'<text x="{tx:.1f}" y="{ty - 22 * sc - ph * 0.28:.1f}" text-anchor="middle" '
                             f'font-size="{7.8 * sc:.1f}" font-family="ui-monospace,monospace" font-weight="700" fill="#ffffff">{_e(pill)}</text>')
        parts.append('</g>')

    parts.append("</svg>")
    return "\n".join(parts)


def _render_timeline_svg(snap, marked_set):
    """Render a crisp light-theme Multi-Lane Activity & Episode Timeline SVG."""
    series = snap.get("series") or {}
    eps = [e for e in (snap.get("episodes") or []) if e.get("state") != "base" and e.get("id") not in marked_set]

    t0, t1 = (snap.get("period") or [None, None])[:2]
    for pts in series.values():
        for t, _ in pts or ():
            t0 = t if t0 is None or t < t0 else t0
            t1 = t if t1 is None or t > t1 else t1
    for e in eps:
        if e.get("t") is not None:
            t0 = e["t"] if t0 is None or e["t"] < t0 else t0
            e1 = e.get("t1") or e["t"]
            t1 = e1 if t1 is None or e1 > t1 else t1
    if t0 is None or t1 is None:
        return '<div class="pdf-empty">No time-series or dated episodes available for timeline rendering.</div>'
    if t1 <= t0:
        t1 = t0 + 3600

    eps_by_src = {}
    for e in eps:
        src = e.get("source") or ""
        if src:
            eps_by_src.setdefault(src, []).append(e)
    sources = list(series.keys())
    for src in eps_by_src:
        if src not in series:
            sources.append(src)
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    sources.sort(key=lambda s: (
        min((sev_rank.get(e.get("sev"), 2) for e in eps_by_src.get(s, ())), default=3),
        -len(eps_by_src.get(s, ())),
        -sum(n for _, n in (series.get(s) or ())),
        s,
    ))
    sources = sources[:12]
    if not sources:
        return '<div class="pdf-empty">No log source lanes recorded.</div>'

    W, LBL_W, PAD_R, AXIS_H, LANE_H = 920, 235, 18, 24, 28
    H = AXIS_H + len(sources) * LANE_H + 10

    def x_of(t):
        return LBL_W + ((float(t) - t0) / max(1.0, float(t1 - t0))) * (W - LBL_W - PAD_R)

    parts = [
        f'<svg class="pdf-svg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Multi-lane Timeline">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="8" fill="#ffffff" stroke="#cbd5e1"/>',
        f'<rect x="0" y="0" width="{W}" height="{AXIS_H}" fill="#f1f5f9"/>',
    ]
    for i in range(7):
        tt = t0 + (i / 6.0) * (t1 - t0)
        x = x_of(tt)
        parts.append(f'<line x1="{x:.1f}" y1="{AXIS_H}" x2="{x:.1f}" y2="{H}" stroke="#e2e8f0" stroke-width="1"/>')
        anc = "end" if i == 6 else ("start" if i == 0 else "middle")
        parts.append(f'<text x="{x:.1f}" y="15" text-anchor="{anc}" font-size="9.5" font-family="ui-monospace,monospace" '
                     f'fill="#475569">{_e(_utc_short(tt))}</text>')

    for idx_s, src in enumerate(sources):
        y = AXIS_H + idx_s * LANE_H
        bg = "#f8fafc" if idx_s % 2 else "#ffffff"
        parts.append(f'<rect x="1" y="{y}" width="{W - 2}" height="{LANE_H}" fill="{bg}"/>')
        parts.append(f'<line x1="0" y1="{y + LANE_H}" x2="{W}" y2="{y + LANE_H}" stroke="#e2e8f0"/>')
        tr_eps = eps_by_src.get(src, [])
        top_sev = min((sev_rank.get(e.get("sev"), 2) for e in tr_eps), default=3)
        dot_c = "#dc2626" if top_sev == 0 else ("#d97706" if top_sev == 1 else "#64748b")
        parts.append(f'<circle cx="10" cy="{y + LANE_H / 2:.1f}" r="3.2" fill="{dot_c}"/>')
        parts.append(f'<text x="18" y="{y + LANE_H / 2 + 3.5:.1f}" font-size="9.5" font-family="ui-monospace,monospace" '
                     f'fill="#0f172a">{_e(_trunc(src, 31))}</text>')

        pts = series.get(src) or []
        if pts:
            max_log = max(0.5, math.log10(1 + max(1, *(n for _, n in pts))))
            for t, n in pts:
                if not n:
                    continue
                x = x_of(t)
                bh = max(2.5, (math.log10(1 + n) / max_log) * (LANE_H - 7))
                parts.append(f'<rect x="{x - 1.5:.1f}" y="{y + LANE_H - 3 - bh:.1f}" width="3" height="{bh:.1f}" '
                             f'rx="0.8" fill="#0284c7" opacity="0.5"/>')

        for ep in sorted(tr_eps, key=lambda e: -((e.get("t1") or e.get("t") or 0) - (e.get("t") or 0))):
            if ep.get("t") is None:
                continue
            x0 = max(LBL_W, x_of(ep["t"]))
            x1 = min(W - PAD_R, max(x0 + 8, x_of(ep.get("t1") or ep["t"])))
            bw = max(8.0, x1 - x0)
            col = _SEV_COL.get(ep.get("sev"), "#64748b")
            op = 0.28 if bw > 140 else 0.85
            parts.append(f'<rect x="{x0:.1f}" y="{y + 4}" width="{bw:.1f}" height="{LANE_H - 8}" rx="3.5" '
                         f'fill="{col}" opacity="{op}" stroke="{col}" stroke-width="1"/>')
            if bw >= 22:
                tc = "#0f172a" if bw > 140 else "#ffffff"
                parts.append(f'<text x="{x0 + 4:.1f}" y="{y + LANE_H / 2 + 3:.1f}" font-size="8.5" font-weight="700" '
                             f'fill="{tc}">{_e(ep["id"])}</text>')

    parts.append("</svg>")
    return "\n".join(parts)


def _render_spike_chart_svg(pts, ep):
    """Focused mini bar chart of ONE source highlighting the spike/change window in red/amber vs baseline."""
    W, H, PAD_L, PAD_R, PAD_T, PAD_B = 340, 112, 34, 10, 16, 20
    if not pts:
        return (f'<svg class="pdf-mini-svg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">'
                f'<rect x="0" y="0" width="{W}" height="{H}" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>'
                f'<text x="{W/2}" y="{H/2}" text-anchor="middle" font-size="10" fill="#64748b">'
                f'Point detection at {_e(_utc_short(ep.get("t")))}</text></svg>')

    s_pts = sorted(pts, key=lambda p: p[0])
    e0 = ep.get("t")
    e1 = ep.get("t1") or e0
    if len(s_pts) > 96 and e0 is not None:
        span = max(86400, (e1 - e0) * 4)
        win = [p for p in s_pts if e0 - span <= p[0] <= e1 + span]
        if len(win) >= 8:
            s_pts = win
    t_min, t_max = s_pts[0][0], s_pts[-1][0]
    if t_max <= t_min:
        t_max = t_min + 3600
    max_n = max(1, *(n for _, n in s_pts))
    plot_w = W - PAD_L - PAD_R
    plot_h = H - PAD_T - PAD_B

    def x_of(t):
        return PAD_L + ((t - t_min) / max(1.0, float(t_max - t_min))) * plot_w

    col_hi = _SEV_COL.get(ep.get("sev"), "#d97706")
    parts = [
        f'<svg class="pdf-mini-svg" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect x="0" y="0" width="{W}" height="{H}" rx="6" fill="#f8fafc" stroke="#cbd5e1"/>',
    ]
    if e0 is not None:
        bx0 = max(PAD_L, x_of(e0))
        bx1 = min(W - PAD_R, max(bx0 + 6, x_of(e1)))
        parts.append(f'<rect x="{bx0:.1f}" y="{PAD_T}" width="{bx1 - bx0:.1f}" height="{plot_h}" '
                     f'fill="{col_hi}" opacity="0.14"/>')
    parts.append(f'<line x1="{PAD_L}" y1="{PAD_T}" x2="{W - PAD_R}" y2="{PAD_T}" stroke="#e2e8f0" stroke-dasharray="2,2"/>')
    parts.append(f'<line x1="{PAD_L}" y1="{H - PAD_B}" x2="{W - PAD_R}" y2="{H - PAD_B}" stroke="#94a3b8"/>')
    parts.append(f'<text x="{PAD_L - 4}" y="{PAD_T + 4}" text-anchor="end" font-size="8.5" fill="#475569">{_e(_num(max_n))}</text>')
    parts.append(f'<text x="{PAD_L - 4}" y="{H - PAD_B}" text-anchor="end" font-size="8.5" fill="#64748b">0</text>')

    bw = max(2.2, min(8.0, plot_w / max(10, len(s_pts)) * 0.8))
    for t, n in s_pts:
        x = x_of(t)
        bh = max(1.5, (n / max_n) * plot_h) if n else 0
        in_win = e0 is not None and (e0 - 3600 <= t <= e1 + 3600)
        fill = col_hi if in_win else "#64748b"
        op = "0.92" if in_win else "0.52"
        if bh:
            parts.append(f'<rect x="{x - bw/2:.1f}" y="{H - PAD_B - bh:.1f}" width="{bw:.1f}" height="{bh:.1f}" '
                         f'rx="1" fill="{fill}" opacity="{op}"/>')

    parts.append(f'<text x="{PAD_L}" y="{H - 5}" font-size="8.5" font-family="ui-monospace,monospace" fill="#475569">{_e(_utc_short(t_min))}</text>')
    parts.append(f'<text x="{W - PAD_R}" y="{H - 5}" text-anchor="end" font-size="8.5" font-family="ui-monospace,monospace" fill="#475569">{_e(_utc_short(t_max))}</text>')
    parts.append(f'<text x="{W - PAD_R}" y="11" text-anchor="end" font-size="8.5" font-weight="700" fill="{col_hi}">Peak {_e(_num(max_n))}/bin</text>')
    parts.append("</svg>")
    return "\n".join(parts)


# ── Cover, Index & Section Builders ────────────────────────────────────────────

# One check per kind of finding: its section, and the coverage records that say whether its logs were collected
# AND analysed by the analysis that makes that finding (a complete export alone says nothing about it): the
# detections read the timelines and raw pulls; the chain is then built from them by the temporal evidence
_EV = ("splunk_export", "detections")
CHECKS = (
    ("episodes", "Attack chain & signal episodes", "sec-chain", _EV + ("temporal_evidence",)),
    ("spikes", "Activity spikes & sudden sources", "sec-forest", _EV),
    ("creds", "Credentials in logs", "sec-creds", _EV),
    ("logons", "Logons & account activity", "sec-logons", ("splunk_export", "logons")),
    ("events", "Key interpreted events", "sec-events", _EV),
    ("http", "HTTP & network payloads", "sec-http", ("splunk_export", "http")),
    ("windows", "PowerShell & Windows execution", "sec-powershell", ("splunk_export", "windows")),
    ("kerberos", "Kerberos & Windows authentication", "sec-kerberos", ("splunk_export", "kerberos")),
    ("indicators", "Signal indicators", "sec-scope", _EV),
)
# worst first: what a check can say is bounded by its least complete record
_COV_RANK = {"failed": 0, "incomplete": 1, "skipped": 2, "": 3, "unobserved": 4, "complete": 5, "verified_zero": 5}
# state -> (word, colour): the word carries the meaning in monochrome print
CHECK_STATES = {"found": ("FOUND", "red"), "clear": ("CHECKED", "green"), "partial": ("PARTIAL", "amber"),
                "failed": ("FAILED", "amber"), "nologs": ("NO LOGS", "grey"), "notrun": ("NOT RUN", "grey"),
                "unknown": ("UNKNOWN", "grey")}


def section_counts(snap, creds=None, marked=(), include_base=False):
    """How many relevant things each check found, as the sections count them (the Python fallback has no
    sections of its own to count with)."""
    marked_set = set(marked or ())
    _, n_sig, _ = _sec_attack_chain(snap, marked_set, str, include_base=include_base)
    return {
        "episodes": n_sig,
        "spikes": _n_changes(snap, marked_set),
        "creds": len(list(creds or [])),
        "logons": _relevant_logons(snap),
        "events": _sec_key_events(snap, marked_set)[1],
        "http": _sec_http_network(snap)[1],
        "windows": _sec_windows_powershell(snap, str)[1],
        "kerberos": len((snap.get("kerberos_analysis") or {}).get("findings") or []),
        "indicators": len(snap.get("indicators") or []),
    }


def _relevant_logons(snap):
    """Accounts whose logons gave a reason to look at them (normal logons alone are no finding)."""
    return sum(1 for p in ((snap.get("logons") or {}).get("accounts") or []) if p.get("compromise_reasons"))


def checks(snap, counts):
    """[(key, label, anchor, state, detail)]: found with its count; otherwise what its coverage says. Missing or
    unread logs are never an all-clear."""
    cov_map = snap.get("coverage") if isinstance(snap.get("coverage"), dict) else {}
    out = []
    for key, label, anchor, modules in CHECKS:
        n = int(counts.get(key) or 0)
        recs = [cov_map.get(m) if isinstance(cov_map.get(m), dict) else None for m in modules]
        cov = min(recs, key=lambda c: _COV_RANK.get(str((c or {}).get("status") or ""), 3))
        st = str((cov or {}).get("status") or "")
        part = ""
        if st == "incomplete":
            part = f"partly checked (scanned {int(cov.get('scanned') or 0):,} of {int(cov.get('eligible') or 0):,})"
        elif st == "failed":
            part = f"checking failed ({int(cov.get('failed') or 0):,} failed)"
        if n:
            out.append((key, label, anchor, "found", f"{n:,} found" + (f"; {part}" if part else "")))
        elif cov is None:
            out.append((key, label, anchor, "unknown", "not recorded for this report"))
        elif st in ("complete", "verified_zero"):
            out.append((key, label, anchor, "clear", "checked, nothing relevant"))
        elif st == "incomplete":
            out.append((key, label, anchor, "partial", part + ", nothing relevant in what was read"))
        elif st == "failed":
            out.append((key, label, anchor, "failed", part))
        elif st == "unobserved":
            out.append((key, label, anchor, "nologs", "no logs of this kind were pulled"))
        else:
            out.append((key, label, anchor, "notrun", "not run"))
    return out


def _sec_checks(rows, present):
    """The checks performed, on the first page: one row each, a found row pointing to its section."""
    trs = []
    for _key, label, anchor, state, detail in rows:
        word, colour = CHECK_STATES[state]
        where = f' · <a href="#{_e(anchor)}">see section</a>' if state == "found" and anchor in present else ""
        trs.append(f'<tr><td class="pdf-chk-name">{_e(label)}</td>'
                   f'<td class="pdf-chk-state"><span class="pdf-chk pdf-chk-{colour}">{word}</span></td>'
                   f'<td class="small">{_e(detail)}{where}</td></tr>')
    return (
        '<section class="pdf-checks-box" id="sec-checks"><h2>Checks performed</h2>'
        '<table class="pdf-tbl pdf-checks"><tbody>' + "".join(trs) + '</tbody></table>'
        '<p class="pdf-muted small">FOUND: relevant findings, in their section. CHECKED: its logs were read in full and '
        'nothing relevant was found. PARTIAL or FAILED: not all of its logs were read. NO LOGS, NOT RUN or UNKNOWN: '
        'nothing can be said either way.</p></section>'
    )


_NEGATIVE_ANSWERS = frozenset({"result", "not_fully_checked"})


def _exec_relevant(snap, rows):
    """The executive summary is worth a page when something was found or an answer says more than 'nothing'."""
    if any(r[3] == "found" for r in rows) or snap.get("actions"):
        return True
    if ((snap.get("assessment") or {}).get("summary") or {}).get("has_findings"):
        return True
    return any(a.get("key") not in _NEGATIVE_ANSWERS for a in (snap.get("answers") or []))


_LINK_RE = re.compile(r'<a ([^>]*?)href="#([^"]+)"([^>]*)>(.*?)</a>', re.S)


def _unlink_missing(page):
    """A reference to a section or episode the report left out is shown as text, never as a dead link."""
    ids = set(re.findall(r'\bid="([^"]+)"', page))
    return _LINK_RE.sub(lambda m: m.group(0) if m.group(2) in ids else
                        f'<span {(m.group(1) + m.group(3)).strip()}>{m.group(4)}</span>', page)


def _sec_cover(title, snap, marked, scrub, checks_html="", report_version=None):
    k = snap.get("kpis") or {}
    p0, p1 = (snap.get("period") or [None, None])[:2]
    keys = [scrub(x) for x in (snap.get("keys") or [])]
    start_ans = next((a for a in (snap.get("answers") or []) if a.get("key") == "how_it_started"), None)
    cover_blurb = scrub((start_ans or {}).get("headline") or snap.get("how_it_started") or "")

    kpis = [
        (_num(k.get("episodes_signal", 0)), "Signal Episodes", "hi" if k.get("high_sev_count") else "ac"),
        (_num(k.get("high_sev_count", 0)), "High Severity", "hi" if k.get("high_sev_count") else ""),
        (_num(k.get("sources_read", 0)), "Log Sources Read", "ac"),
        (_num(k.get("clear_creds_count", 0)), "Clear Credentials", "hi" if k.get("clear_creds_count") else ""),
        (_num(k.get("http_matches_count", 0)), "HTTP Payloads", "hi" if k.get("http_matches_count") else ""),
        (_num(k.get("logons_total", 0)), "Logon Events", ""),
    ]
    kpi_html = '<div class="pdf-kpi-grid">' + "".join(
        f'<div class="pdf-kpi {cls}"><div class="pdf-kpi-v">{v}</div><div class="pdf-kpi-l">{lbl}</div></div>'
        for v, lbl, cls in kpis
    ) + '</div>' if any(v not in ("0", "") for v, _, _ in kpis) else ""
    version = f" · Report version {int(report_version)}" if report_version is not None else ""

    keys_html = "".join(f'<span class="pdf-chip">{_e(x)}</span>' for x in keys) or '<span class="pdf-muted">—</span>'
    marks_html = (
        f'<p class="ws-marks-note">Marked as baseline/expected in this investigation: '
        f'{_ep_links(marked)} (dimmed/excluded from primary attack chain).</p>'
        if marked else ""
    )

    return (
        '<section class="pdf-sec pdf-cover-page" id="sec-cover">'
        '<div class="pdf-cover-top">'
        '<div class="pdf-brand">splunk&gt;<b>voyager</b></div>'
        '<div class="pdf-eyebrow">SECURITY INCIDENT INVESTIGATION REPORT</div>'
        f'<h1 class="pdf-cover-title">{_e(title)}</h1>'
        + (f'<p class="pdf-cover-lead">{_e(cover_blurb)}</p>' if cover_blurb else "")
        + '</div>'
        '<div class="pdf-cover-meta-grid">'
        f'<div class="pdf-cover-meta-card"><div class="pdf-meta-k">Investigation period</div>'
        f'<div class="pdf-meta-v mono">{_e(_utc(p0))} → {_e(_utc(p1))}</div></div>'
        f'<div class="pdf-cover-meta-card"><div class="pdf-meta-k">Report generated</div>'
        f'<div class="pdf-meta-v mono">{_e(_utc(snap.get("written")))}{version}</div></div>'
        f'<div class="pdf-cover-meta-card pdf-span-2"><div class="pdf-meta-k">Mapped Key Entities ({len(keys)})</div>'
        f'<div class="pdf-chips">{keys_html}</div></div>'
        '</div>'
        + kpi_html
        + marks_html
        + checks_html
        + '<div class="pdf-cover-foot">CONFIDENTIAL — FOR INCIDENT RESPONSE &amp; SECURITY OPERATIONS USE</div>'
        '</section>'
    )


def _sec_index(toc_entries):
    rows = []
    for num, anchor, title_txt, desc, count_badge in toc_entries:
        rows.append(
            f'<li class="pdf-toc-item">'
            f'<a class="pdf-toc-link" href="#{_e(anchor)}">'
            f'<span class="pdf-toc-num">{_e(num)}</span>'
            f'<span class="pdf-toc-main"><strong>{_e(title_txt)}</strong>'
            f'<span class="pdf-toc-desc">{_e(desc)}</span></span>'
            f'<span class="pdf-toc-badge">{_e(count_badge)}</span>'
            '</a></li>'
        )
    return (
        '<section class="pdf-sec pdf-break" id="sec-index">'
        '<div class="pdf-sec-kicker">NAVIGATION</div>'
        '<h2>Table of Contents</h2>'
        '<p class="pdf-muted" style="margin-top:0">Click any section below or any <code>E##</code> episode badge '
        'throughout this report to jump directly to its forensic detail.</p>'
        '<ol class="pdf-toc">' + "".join(rows) + '</ol>'
        '</section>'
    )


def _chain_badge_pdf(lk, label):
    t = str(lk or "").lower()
    if t == "anchor":
        return "b-chain", "★ Main Anchor"
    if t == "independent":
        return "b-medium", f"⚡ {label or 'independent activity'}"
    if t in ("high", "confirmed"):
        return "b-high", f"⛓ {label or 'shown by the logs'}"
    if t in ("moderate", "possible", "plausible"):
        return "b-medium", f"⛓ {label or 'possible'}"
    if t == "ambiguous":
        return "b-low", f"⛓ {label or 'order unclear (clocks overlap)'}"
    if t == "used_after_reset":
        return "b-high", label or "the account was used after its password was reset"
    if t in ("impossible_before", "impossible_revoked"):
        return "b-low", label or "not possible: happened before"
    if t == "search_incomplete":
        return "b-low", label or "chain search was not finished"
    if t == "weak":
        return "b-low", f"⛓ {label or 'possible'}"
    return "b-low", label or "not linked"


def _chain_trail_pdf(hops, scrub):
    if not hops:
        return ""
    parts = [scrub(hops[0].get("from") or "")]
    for h in hops:
        t_s = f" @{_utc_short(h.get('t0'))}" if h.get("t0") else ""
        parts.append(f"→ [{_trunc(scrub(h.get('label') or ''), 22)}{t_s}] → {scrub(h.get('to') or '')}")
    return " ".join(parts)


def _tier_badge_pdf(tier):
    t = str(tier or "").lower()
    if t == "compromise":
        return "b-high", "Likely Compromise"
    if t == "at_risk":
        return "b-medium", "At Risk — Verify"
    if t == "log_leak":
        return "b-leak", "Log Leak (Hygiene)"
    return "b-low", "Verification Only"


def _filter_exec_answers(answers, creds=None):
    """Hide empty/stale 'Credentials in clear' (0 clear credential(s) disclosed) cards when no credentials were disclosed."""
    c_rows = list(creds or [])
    has_clear = any(str(c.get("verdict") or "").lower() in ("in clear", "clear") for c in c_rows)
    out = []
    for a in (answers or ()):
        if a.get("key") == "result":            # "No detections were found": the checks summary says what was not found
            continue
        if a.get("key") == "credentials_in_clear":
            if not c_rows:
                continue
            if not has_clear and re.match(r"(?i)^0\s+clear\s+credential", str(a.get("headline") or "").strip()):
                continue
        out.append(a)
    return out


def _sec_executive(snap, scrub, creds=None):
    answers = _filter_exec_answers(snap.get("answers") or [], creds=creds)
    actions = snap.get("actions") or []
    out = ['<section class="pdf-sec pdf-break" id="sec-exec"><h2>Executive Summary</h2>']
    beh = snap.get("behaviour") if isinstance(snap, dict) else None
    if isinstance(beh, dict) and beh.get("lead_line"):
        out.append(f'<p class="pdf-callout"><strong>{_e(scrub(beh["lead_line"]))}</strong>'
                   + (f'<br><span class="pdf-muted">{_e(scrub(beh.get("status_line") or ""))}</span>' if beh.get("status_line") else '')
                   + '</p>')
        c_items = (
            [f'<li><strong>Contradiction:</strong> {_e(scrub(c))}.</li>' for c in (beh.get("contradictions") or ())]
            + [f'<li><strong>Missing prerequisite:</strong> {_e(scrub(m))}.</li>' for m in (beh.get("missing_prereqs") or ())]
        )
        if c_items:
            out.append('<ul class="pdf-ans-list">' + "".join(c_items) + '</ul>')
        alts = beh.get("alternatives") or []
        if alts:
            out.append('<ul class="pdf-ans-list">' + "".join(
                f'<li><strong>Alternative ({_e(scrub(a.get("title") or ""))}):</strong> {_e(scrub(a.get("reason") or ""))}.</li>'
                for a in alts
            ) + '</ul>')
        # said once: activity the scenario or another linked group tells is not called unrelated as well
        told = {e.get("id") for e in (snap.get("episodes") or []) if e.get("state") == "chain"}
        unrels = [u for u in beh.get("unrelated") or [] if not told & set(u.get("episodes") or ())]
        if unrels:
            out.append('<ul class="pdf-ans-list">' + "".join(
                f'<li><strong>Unrelated ({_e(scrub(u.get("title") or ""))}):</strong> {_e(scrub(u.get("summary") or ""))}</li>'
                for u in unrels
            ) + '</ul>')
    if answers:
        out.append('<div class="pdf-ans-grid">')
        for a in answers:
            sev = a.get("sev") or "info"
            lbl = _e(a.get("label") or "")
            head = _e(scrub(a.get("headline") or ""))
            metrics = a.get("metrics") or []
            bullets = a.get("bullets") or []
            # Never collapse E## references: include ALL episodes + extra_episodes as clickable hyperlinks
            all_eps = list(a.get("episodes") or []) + list(a.get("extra_episodes") or [])
            card = [f'<div class="pdf-ans sev-{_e(sev)}">', f'<div class="pdf-ans-lbl">{lbl}</div>']
            if head:
                card.append(f'<div class="pdf-ans-head">{head}</div>')
            if metrics:
                card.append('<div class="pdf-chips">' + "".join(
                    f'<span class="pdf-chip">{_e(scrub(m))}</span>' for m in metrics
                ) + '</div>')
            if bullets:
                card.append('<ul class="pdf-ans-list">' + "".join(
                    f'<li>{"<b>" + _e(scrub(b["k"])) + ":</b> " if b.get("k") else ""}{_e(scrub(b.get("v") or ""))}</li>'
                    for b in bullets
                ) + '</ul>')
            elif not head:
                card.append(f'<p class="pdf-txt">{_e(scrub(a.get("text") or ""))}</p>')
            if all_eps:
                card.append('<div class="pdf-chips">' + _ep_links(all_eps) + '</div>')
            card.append('</div>')
            out.append("".join(card))
        out.append('</div>')

    # 1.1 Compromise vs. Passive Log Leaks & Blast-Radius Ledger (Release 18.23)
    assess = snap.get("assessment") or {}
    sm = assess.get("summary") or {}
    if sm.get("has_findings"):
        br = assess.get("blast_radius") or []
        gaps = assess.get("blind_spots") or []
        leaks = [c for c in (assess.get("credentials") or []) if c.get("tier") == "log_leak"]
        out.append('<h3>Compromise vs. Passive Log Leaks &amp; Blast-Radius Assessment</h3>')
        out.append(
            '<div class="pdf-chips" style="margin-bottom:8px">'
            f'<span class="pdf-badge b-high">{int(sm.get("compromise_count") or 0)} Likely Compromise</span>'
            f'<span class="pdf-badge b-medium">{int(sm.get("at_risk_count") or 0)} At Risk — Verify</span>'
            f'<span class="pdf-badge b-leak">{int(sm.get("log_leak_count") or 0)} Passive Log Hygiene Leak(s)</span>'
            '</div>'
        )
        if br:
            anc_lbl = ((assess.get("chains") or {}).get("anchor") or {}).get("label") or ""
            chain_hdr = f"Chain from {_e(_trunc(anc_lbl, 18))}" if anc_lbl else "Compromise Chain"
            out.append(
                '<h4>What Could Have Been Compromised (Blast Radius)</h4>'
                '<table class="pdf-tbl"><thead><tr>'
                f'<th>Asset</th><th>Assessment</th><th>{chain_hdr}</th><th>Exposure &amp; Evidence</th><th>Episodes</th>'
                '</tr></thead><tbody>'
            )
            for b in br[:16]:
                bcls, btxt = _tier_badge_pdf(b.get("tier"))
                ccls, ctxt = _chain_badge_pdf(b.get("chain_likelihood"), b.get("chain_label"))
                trail_s = _chain_trail_pdf(b.get("chain_hops") or [], scrub)
                chain_html = (
                    f'<span class="pdf-badge {ccls}">{_e(ctxt)}</span>'
                    + (f'<div class="pdf-assess-sub mono">{_e(trail_s)}</div>' if trail_s else "")
                )
                reasons_s = " · ".join(scrub(r) for r in (b.get("reasons") or []))
                exp_s = f'<div class="pdf-muted">{_e(b.get("exposure_vector"))}</div>' if b.get("exposure_vector") else ""
                post_s = (f'<div class="pdf-assess-sub" style="color:#b45309"><b>Post-exposure:</b> {_e(scrub(b["post_use"]))}</div>'
                          if b.get("post_use") else "")
                touched_list = list(b.get("touched") or [])
                touched_more = (
                    f'<span class="pdf-chip">+{len(touched_list) - 5} more</span>'
                    if len(touched_list) > 5 else ""
                )
                touched_html = (
                    '<div class="pdf-chips">' + "".join(
                        f'<span class="pdf-chip">{_e(scrub(t))}</span>' for t in touched_list[:5]
                    ) + touched_more + '</div>'
                    if touched_list else ""
                )
                ep_html = _ep_links(b.get("episodes") or []) or '<span class="pdf-muted">—</span>'
                out.append(
                    '<tr>'
                    f'<td class="mono"><strong>{_e(scrub(b.get("asset") or ""))}</strong>'
                    f'<div class="pdf-muted">{_e(b.get("kind") or "")}</div></td>'
                    f'<td><span class="pdf-badge {bcls}">{_e(btxt)}</span></td>'
                    f'<td class="small">{chain_html}</td>'
                    f'<td class="small">{exp_s}<div>{_e(reasons_s or "—")}</div>{post_s}{touched_html}</td>'
                    f'<td class="mono small"><div class="pdf-chips">{ep_html}</div></td>'
                    '</tr>'
                )
            if len(br) > 16:
                out.append(
                    f'<tr><td colspan="5" class="small pdf-muted">+{len(br) - 16} more asset(s) in workspace</td></tr>'
                )
            out.append('</tbody></table>')
        if leaks:
            leak_srcs = list(dict.fromkeys(s for c in leaks for s in (c.get("sources") or [])))
            leak_refs = ", ".join(c.get("ref") or "" for c in leaks if c.get("ref"))
            more_l = f" (+{len(leaks) - 10} more)" if len(leaks) > 10 else ""
            out.append(
                f'<p class="pdf-callout"><strong>Passive Information Leaks in Logs (Hygiene Only):</strong> '
                f'{len(leaks)} secret(s)/token(s) ({_e(leak_refs)}{more_l}) appeared in internal telemetry'
                + (f' ({_e(", ".join(leak_srcs[:4]))})' if leak_srcs else '')
                + ' with no correlated attack, external exposure, or logon abuse seen. Remediate logging/redaction and rotate as routine hygiene.</p>'
            )
        if gaps:
            out.append(
                '<div class="pdf-gap-box"><strong>Verification Blind Spots (cannot fully confirm or rule out compromise without these):</strong>'
                '<ul>' + "".join(f'<li>{_e(scrub(g))}</li>' for g in gaps) + '</ul></div>'
            )

    if actions:
        out.append('<h3>Priority Response Actions</h3><ol class="pdf-act-list">')
        for act in actions:
            tech = f' <span class="pdf-chip">{_e(act["tech"])}</span>' if act.get("tech") else ""
            eps_html = f' {_ep_links(act.get("episodes") or [])}' if act.get("episodes") else ""
            out.append(f'<li><strong>{_e(scrub(act.get("label") or ""))}</strong>{tech}{eps_html} — '
                       f'{_e(scrub(act.get("text") or ""))}</li>')
        out.append('</ol>')
    out.append('</section>')
    return "\n".join(out)


_NUM_ARRAY_RE = re.compile(r"\[(?:\s*-?\d+(?:\.\d+)?\s*,){12,}[^\]]*\]")


def _clean_summary_text(text, scrub):
    """Scrub secrets, remove synthetic 'password K##' text, and compact giant debug/token-ID arrays
    (e.g. LLM prompt_token_ids=[8506, ...]) so episode cards stay crisp and never sprawl across a page."""
    s = scrub(text)
    s = re.sub(r"\bpassword\s+of\s+([^,(]+?)\s*\(\s*K\d+\s*\)", r"password of \1", s, flags=re.I)
    s = re.sub(r"\bpassword\s+K\d+\b", "mapped password", s, flags=re.I)
    s = _NUM_ARRAY_RE.sub("[…numeric array…]", s)
    # Cap multi-KB `message=...` debug dumps inside top activity summaries without touching real `command=...`
    m_msg = re.search(r"(\bmessage=)(.+)", s)
    if m_msg and len(m_msg.group(2)) > 240:
        s = s[:m_msg.start(2)] + m_msg.group(2)[:240].rstrip() + "…)"
    return s


def _group_corr_html(ids_m, cmd_m):
    """Aggregate identical Command <-> Suricata correlation matches by (binary/signature, via) so 9 identical
    curl matches render as ONE crisp group pill with ALL clickable E## hyperlinks instead of 9 duplicate rows."""
    out = []
    if ids_m:
        by_i = {}
        for m in ids_m:
            k = (m.get("via") or "", m.get("signature") or "")
            by_i.setdefault(k, []).append(m["ep"])
        for (via, _sig), eids in by_i.items():
            uniq = list(dict.fromkeys(eids))
            if len(uniq) == 1:
                out.append(_ep_link(uniq[0], cls="pdf-badge b-high", label=f"⚡ Suricata {uniq[0]} ({via})"))
            else:
                out.append(
                    f'<span class="pdf-corr-grp grp-ids"><span class="pdf-badge b-high">⚡ {len(uniq)}× Suricata</span> '
                    f'<span class="small mono">({_e(via)})</span> {_ep_links(uniq)}</span>'
                )
    if cmd_m:
        by_c = {}
        for m in cmd_m:
            k = (m.get("binary") or "cmd", m.get("via") or "")
            by_c.setdefault(k, []).append(m["ep"])
        for (binary, via), eids in by_c.items():
            uniq = list(dict.fromkeys(eids))
            if len(uniq) == 1:
                out.append(_ep_link(uniq[0], cls="pdf-badge b-chain", label=f"⚡ Command {uniq[0]} ({binary} · {via})"))
            else:
                out.append(
                    f'<span class="pdf-corr-grp grp-cmd"><span class="pdf-badge b-chain">⚡ {len(uniq)}× {binary}</span> '
                    f'<span class="small mono">({_e(via)})</span> {_ep_links(uniq)}</span>'
                )
    return " ".join(out)


def _is_explainable_change(ep):
    """True when a drift/change episode (spike, new source, busy window) has concrete forensic explanation
    (high severity, embedded detections, correlated commands/IDS, logon breakdown, or meaningful parsed activity
    like command/Windows EventID/HTTP URI/status). Pure unexplained volume drifts are omitted from primary PDF."""
    if ep.get("kind") != "change":
        return True
    if ep.get("sev") == "high":
        return True
    if ep.get("det_items") or ep.get("detections") or ep.get("inside"):
        return True
    if ep.get("ids_matches") or ep.get("cmd_matches"):
        return True
    if ep.get("logons_in"):
        return True
    kinds = ep.get("kinds")
    if isinstance(kinds, list) and kinds:
        for k in kinds[:3]:
            kf = k.get("fields") or {}
            # Real forensic context: executed command, Windows Event ID, HTTP URI/status (not just cache MISS + bytes)
            if kf.get("command") or kf.get("event_id") or kf.get("uri") or kf.get("url") or kf.get("status"):
                return True
            if kf.get("process") or kf.get("target_account"):
                return True
            # Non-DEBUG application error/warning
            if str(kf.get("level") or "").upper() in ("WARN", "WARNING", "ERROR", "CRITICAL", "FATAL"):
                return True
    return False


def _spikes(snap, marked_set):
    """(the spikes and sudden sources the report explains, how many low-context ones were left out)."""
    all_eps = [e for e in (snap.get("episodes") or []) if e.get("state") != "base" and e.get("id") not in marked_set]
    raw_spikes = [e for e in all_eps if e.get("kind") == "change" or str(e.get("rule") or "").startswith("timeline.")]
    # Only include spikes/new-sources in the PDF when we can explain what happened inside them
    spikes = [e for e in raw_spikes if _is_explainable_change(e)]
    omitted_spikes = len(raw_spikes) - len(spikes)
    if not spikes:
        spikes = [e for e in all_eps if e.get("sev") in ("high", "medium") and _is_explainable_change(e)][:6]
    else:
        sev_ord = {"high": 0, "medium": 1, "low": 2}
        spikes.sort(key=lambda e: (sev_ord.get(e.get("sev"), 2), e.get("t") or 0))
        spikes = spikes[:8]
    return spikes, omitted_spikes


def _n_changes(snap, marked_set):
    """Spikes and sudden sources the report can explain."""
    return sum(1 for e in (snap.get("episodes") or [])
               if e.get("state") != "base" and e.get("id") not in marked_set
               and (e.get("kind") == "change" or str(e.get("rule") or "").startswith("timeline."))
               and _is_explainable_change(e))


def _sec_forest_to_trees(snap, marked_set, scrub, graph_data):
    out = ['<section class="pdf-sec pdf-break" id="sec-forest">'
           '<h2>Forest to Trees: Topology, Timeline &amp; Activity Spikes</h2>']

    if graph_data.get("nodes"):
        out.append(
            '<div class="pdf-vis-block">'
            '<div class="pdf-vis-hdr"><h3>Entity &amp; Attack Relationship Map</h3>'
            '<div class="pdf-legend">'
            '<span><i style="background:#dc2626"></i>High severity</span>'
            '<span><i style="background:#d97706"></i>Medium / logon anomaly</span>'
            '<span><i style="background:#7c3aed"></i>User ↔ Password</span>'
            '<span><i style="background:#64748b"></i>Context</span>'
            '<span><i style="background:rgba(2,132,199,.18);border:1px dashed #0284c7"></i>Log source area</span>'
            '<span><i style="background:#e11d48;border:1px dashed #881337"></i>Time-ordered chain</span>'
            '</div></div>'
            '<div id="pdf-live-shot" class="pdf-live-shot" hidden>'
            '<img id="pdf-live-img" alt="Live Workspace Graph Snapshot">'
            '<div class="pdf-caption">Exact viewport captured directly from the active Workspace Maltego canvas.</div>'
            '</div>'
            f'<div id="pdf-vec-graph">{_render_graph_svg(graph_data)}</div>'
            '</div>'
        )

    tl_svg = _render_timeline_svg(snap, marked_set)
    if 'class="pdf-empty"' not in tl_svg:
        out.append('<div class="pdf-vis-block"><h3>Multi-Lane Activity &amp; Episode Timeline</h3>' + tl_svg + '</div>')

    series = snap.get("series") or {}
    spikes, omitted_spikes = _spikes(snap, marked_set)

    if spikes:
        out.append('<h3>Focused Spike &amp; Sudden-Source Breakdown</h3>')
        if omitted_spikes:
            out.append(f'<p class="pdf-muted" style="margin-top:0">Showing {len(spikes)} explained spike(s)/peak(s); '
                       f'{omitted_spikes} low-context volume drift(s) without suspicious detections or parsed activity were omitted (available in Baseline / Excel workbook).</p>')
        out.append('<div class="pdf-spike-grid">')
        for ep in spikes:
            pts = series.get(ep.get("source") or "") or []
            sev = ep.get("sev") or "low"
            drivers = ep.get("drivers") or []
            inside = ep.get("inside") or []
            d_chips = "".join(
                f'<span class="pdf-chip{" is-new" if d.get("new") else ""}">'
                f'{_e(scrub(d.get("value") or ""))} ({_e(_num(d.get("inn")))}{" NEW" if d.get("new") else ""})</span>'
                for d in drivers[:6]
            )
            in_txt = (f'<div class="pdf-spike-meta"><strong>Detections inside window:</strong> '
                      f'{_ep_links(inside)}</div>' if inside else "")
            corr_html = _group_corr_html(ep.get("ids_matches") or [], ep.get("cmd_matches") or [])
            if corr_html:
                corr_html = f'<div class="pdf-spike-meta">{corr_html}</div>'
            ep_id = ep["id"]
            ep_badge = _ep_link(ep_id, cls=f"pdf-badge b-{sev}", label=f"{ep_id} · {sev.upper()}")
            out.append(
                f'<div class="pdf-spike-card sev-{_e(sev)}" data-spike-ep="{_e(ep_id)}">'
                f'<div class="pdf-spike-chart">{_render_spike_chart_svg(pts, ep)}</div>'
                '<div class="pdf-spike-body">'
                f'<div class="pdf-card-top">'
                f'{ep_badge}'
                f'<span class="pdf-badge b-src">{_e(ep.get("source") or "—")}</span>'
                f'</div>'
                f'<div class="pdf-spike-title">{_e(_clean_summary_text(ep.get("headline") or ep.get("what") or "", scrub))}</div>'
                f'<div class="pdf-spike-time">{_e(_utc(ep.get("t")))}'
                f'{(" → " + _e(_utc(ep.get("t1")))) if ep.get("t1") and ep.get("t1") != ep.get("t") else ""}</div>'
                f'<div class="pdf-spike-sum">{_e(_clean_summary_text(ep.get("summary") or ep.get("why") or "", scrub))}</div>'
                + (f'<div class="pdf-chips"><span class="pdf-muted">Drivers:</span> {d_chips}</div>' if d_chips else "")
                + in_txt
                + corr_html
                + '</div></div>'
            )
        out.append('</div>')

    out.append('</section>')
    return "\n".join(out), len(spikes)


def _sec_attack_chain(snap, marked_set, scrub, include_base=False):
    eps = snap.get("episodes") or []
    sig_all = [e for e in eps if e.get("state") != "base" and e.get("id") not in marked_set]
    sig = [e for e in sig_all if _is_explainable_change(e)]
    omitted_changes = [e for e in sig_all if not _is_explainable_change(e)]
    base = [e for e in eps if e.get("state") == "base" or e.get("id") in marked_set] + omitted_changes
    out = [f'<section class="pdf-sec pdf-break" id="sec-chain"><h2>Attack Chain &amp; Signal Episodes ({len(sig)})</h2>']
    if omitted_changes:
        out.append(f'<p class="pdf-muted" style="margin-top:0">{len(omitted_changes)} unexplained low-context volume/source drift(s) '
                   'with no embedded detections were moved to the optional Baseline section (toggle <em>Include baseline</em> to view).</p>')
    if not sig and not (include_base and base):
        return "", 0, len(base)
    if sig:
        for ep in sig:
            sev = ep.get("sev") or "low"
            chain_b = '<span class="pdf-badge b-chain">CHAIN</span>' if ep.get("state") == "chain" else ""
            hosts = ", ".join(ep.get("hosts") or [])
            lk = ep.get("link") or {}
            lk_s = (f'Linked to {_ep_link(lk["to"])} via {_e(scrub((lk.get("via") or {}).get("value") or ""))}'
                    if lk.get("to") else "")
            corr_html = _group_corr_html(ep.get("ids_matches") or [], ep.get("cmd_matches") or [])
            out.append(
                f'<div class="card pdf-ep sev-{_e(sev)}" id="ep-{_e(ep["id"])}" data-ep="{_e(ep["id"])}">'
                '<div class="pdf-card-top">'
                f'<span class="pdf-badge b-{_e(sev)}">{_e(ep["id"])} · {_e(sev.upper())}</span>'
                f'{chain_b}'
                f'<span class="pdf-badge b-src">{_e(ep.get("source") or "—")}</span>'
                f'<span class="pdf-ep-title">{_e(_clean_summary_text(ep.get("headline") or ep.get("what") or "", scrub))}</span>'
                f'<span class="pdf-ep-time">{_e(_utc(ep.get("t")))}</span>'
                '</div>'
                f'<div class="pdf-ep-sum">{_e(_clean_summary_text(ep.get("summary") or ep.get("why") or "", scrub))}</div>'
                '<div class="pdf-ep-foot">'
                + (f'<span><strong>Hosts:</strong> {_e(hosts)}</span>' if hosts else "")
                + (f'<span>{lk_s}</span>' if lk_s else "")
                + (f'<span><strong>Events:</strong> {_e(_num(ep.get("count")))}</span>' if ep.get("count") else "")
                + '</div>'
                + (f'<div class="pdf-chips" style="margin-top:5px">{corr_html}</div>' if corr_html else "")
                + '</div>'
            )
    if base:
        out.append(f'<div class="pdf-baseline-wrap" id="pdf-baseline-wrap"{"" if include_base else " hidden"}>'
                   f'<h3>Baseline, Analyst-Marked &amp; Low-Context Drift Episodes ({len(base)})</h3>')
        for ep in base:
            out.append(
                f'<div class="card pdf-ep ws-marked" id="ep-{_e(ep["id"])}" data-ep="{_e(ep["id"])}">'
                f'<div class="pdf-card-top"><span class="pdf-badge b-low">{_e(ep["id"])}</span>'
                f'<span class="pdf-badge b-src">{_e(ep.get("source") or "—")}</span>'
                f'<span class="pdf-ep-title">{_e(_clean_summary_text(ep.get("headline") or ep.get("what") or "", scrub))}</span>'
                f'<span class="pdf-ep-time">{_e(_utc(ep.get("t")))}</span></div>'
                '</div>'
            )
        out.append('</div>')
    out.append('</section>')
    return "\n".join(out), len(sig), len(base)


def _cred_priority_group(c):
    ct = str(c.get("cred_type") or "").strip()
    verd = str(c.get("verdict") or "").strip().lower()
    if verd == "in clear" and (ct == "Password" or not ct):
        return "passwords"
    if ct in ("API Key", "API Key ID", "Session Token", "JWT", "Token", "Private Key") or verd in ("token", "key id", "private key"):
        return "tokens"
    return "other"


def _sec_credentials(creds, snap=None, mask_creds=False):
    """Section 4: ALWAYS uses exact `<h2>Credentials found</h2>` heading and groups by priority:
      4.1 Clear-Text Passwords (highest risk)
      4.2 API Keys, Session Tokens, JWTs & Private Keys
      4.3 Password Hashes, Redacted & Placeholders (verification ledger)"""
    rows = list(creds or [])
    if not rows:
        return "", (0, 0, 0)
    assess_by_ref = {
        c["ref"]: c for c in (((snap or {}).get("assessment") or {}).get("credentials") or [])
        if isinstance(c, dict) and c.get("ref")
    }
    pw_rows = [c for c in rows if _cred_priority_group(c) == "passwords"]
    tok_rows = [c for c in rows if _cred_priority_group(c) == "tokens"]
    oth_rows = [c for c in rows if _cred_priority_group(c) == "other"]
    wd_cnt = sum(1 for c in pw_rows if (c.get("quality") or (assess_by_ref.get(c.get("ref")) or {}).get("quality")) == "identifier_like")

    out = ['<section class="pdf-sec pdf-break" id="sec-creds"><h2>Credentials found</h2>']
    out.append(
        '<div class="pdf-chips" style="margin-bottom:10px">'
        f'<span class="pdf-badge b-high">{len(pw_rows)} Clear Password(s)</span>'
        + (f'<span class="pdf-badge b-low">{wd_cnt} Word+Digits (verify)</span>' if wd_cnt else '')
        + f'<span class="pdf-badge b-medium">{len(tok_rows)} API Key(s) / Token(s) / JWT(s)</span>'
        + f'<span class="pdf-badge b-low">{len(oth_rows)} Hash(es) / Redacted / Other</span>'
        + '</div>'
    )

    def render_table(title_txt, badge_cls, items, show_samples=True):
        if not items:
            return ""
        t = [f'<div class="pdf-subsec"><h3 class="pdf-cred-hdr {badge_cls}">{_e(title_txt)} ({len(items)})</h3>',
             '<table class="pdf-tbl"><thead><tr>'
             '<th>Ref</th><th>Type</th><th>Assessment</th><th>Account</th><th>Value</th><th>Verdict</th>'
             '<th>Window (UTC)</th><th>Where Seen &amp; Episodes</th>'
             '</tr></thead><tbody>']
        for c in items:
            is_clear = c.get("verdict") == "in clear"
            a_info = c if c.get("tier") else (assess_by_ref.get(c.get("ref")) or {})
            a_tier = a_info.get("tier") or ("at_risk" if is_clear else "non_secret")
            tcls, ttxt = _tier_badge_pdf(a_tier)
            a_reason = ((a_info.get("risk_reasons") or [])[:1] or (a_info.get("mitigating") or [])[:1] or [""])[0]
            a_vec = a_info.get("exposure_vector") or ""
            c_lk = a_info.get("chain_likelihood") or ""
            c_lbl = a_info.get("chain_label") or ""
            c_trail = _chain_trail_pdf(a_info.get("chain_hops") or [], lambda x: str(x or ""))
            c_badge_html = ""
            if c_lk and c_lk != "none":
                cc, ct = _chain_badge_pdf(c_lk, c_lbl)
                c_badge_html = f' <span class="pdf-badge {cc}">{_e(ct)}</span>'
            assess_html = (
                f'<span class="pdf-badge {tcls}">{_e(ttxt)}</span>{c_badge_html}'
                + (f'<div class="pdf-assess-sub mono">{_e(c_trail)}</div>' if c_trail else "")
                + (f'<div class="pdf-assess-sub">{_e(a_vec)}</div>' if a_vec else "")
                + (f'<div class="pdf-assess-sub">{_e(a_reason)}</div>' if a_reason else "")
            )
            shown_val = (f'[REDACTED — {c.get("ref") or "secret"}]' if (mask_creds and is_clear) else c.get("value"))
            val_html = (f'<code class="cred-secret" data-ref="{_e(c.get("ref"))}">{_e(shown_val)}</code>'
                        if is_clear else f'<code class="pdf-code">{_e(c.get("value") or "—")}</code>')
            where = " · ".join(x for x in [
                ", ".join(c.get("hosts") or []),
                ", ".join(c.get("channels") or []),
                ", ".join(c.get("sources") or []),
            ] if x) or "—"
            ep_chips = f'<div class="pdf-chips">{_ep_links(c.get("steps") or [])}</div>' if c.get("steps") else ""
            smp_html = ""
            if show_samples and (c.get("samples") or []):
                st, sh, ssrc, sraw = c["samples"][0]
                smp_html = (f'<div class="pdf-raw-snip"><span class="pdf-muted">{_e(_utc(st, True))} · {_e(sh)}</span> '
                            f'<code>{_e(sraw)}</code></div>')
            q_code = c.get("quality") or a_info.get("quality") or ""
            q_lbl = c.get("quality_label") or a_info.get("quality_label") or ""
            q_cls = {"strong": "b-high", "moderate": "b-medium", "weak": "b-low", "identifier_like": "b-low"}.get(q_code, "b-low")
            q_badge = f'<div style="margin-top:3px"><span class="pdf-badge {q_cls}">{_e(q_lbl)}</span></div>' if q_lbl else ""
            c_stimes = [s[0] for s in (c.get("samples") or []) if isinstance(s, (list, tuple)) and s and s[0] is not None]
            c_t0 = c.get("t0") if c.get("t0") is not None else (min(c_stimes) if c_stimes else None)
            c_t1 = c.get("t1") if c.get("t1") is not None else (max(c_stimes) if c_stimes else None)
            t.append(
                '<tr>'
                f'<td class="mono">{_e(c.get("ref"))}</td>'
                f'<td><span class="pdf-badge b-src">{_e(c.get("cred_type") or "Credential")}</span>{q_badge}</td>'
                f'<td class="small">{assess_html}</td>'
                f'<td class="mono"><strong>{_e(c.get("account") or "not named")}</strong></td>'
                f'<td>{val_html}{smp_html}</td>'
                f'<td><span class="pdf-badge {"b-high" if is_clear else "b-low"}">{_e(c.get("verdict"))}</span></td>'
                f'<td class="mono small">{_e(_utc_span(c_t0, c_t1))}</td>'
                f'<td class="mono small">{_e(where)}{ep_chips}</td>'
                '</tr>'
            )
        t.append('</tbody></table></div>')
        return "".join(t)

    out.append(render_table("4.1 Clear-Text Passwords (Immediate Rotation Priority)", "hdr-high", pw_rows, show_samples=True))
    out.append(render_table("4.2 API Keys, Session Tokens, JWTs & Private Keys", "hdr-med", tok_rows, show_samples=False))
    out.append(render_table("4.3 Password Hashes, Redacted & Placeholders (Verification Ledger)", "hdr-low", oth_rows, show_samples=False))
    out.append('</section>')
    return "\n".join(out), (len(pw_rows), len(tok_rows), len(oth_rows))


def _sec_logons_and_activity(snap):
    """Section 5: Suspicious Logon & Compromised Account Activity (consolidated per unique account)."""
    lg = snap.get("logons") or {}
    profs = lg.get("accounts") or []
    rows = lg.get("rows") or []
    if not profs and not rows and not lg.get("summary"):
        return "", 0

    out = ['<section class="pdf-sec pdf-break" id="sec-logons"><h2>Suspicious Logon &amp; Compromised Account Activity</h2>']
    if lg.get("summary"):
        out.append(f'<p class="pdf-callout">{_e(lg["summary"])}</p>')

    if profs:
        for p in profs:
            hs = p.get("hourly_summary") or {}
            reasons = "".join(f'<span class="pdf-badge b-high">{_e(r)}</span>' for r in (p.get("compromise_reasons") or []))
            rate_s = (f'avg {_num(hs["avg_per_hour"])}/hr · peak {_num(hs["peak_total"])}/hr @ {_utc(hs.get("peak_hour"))}'
                      if hs.get("peak_total") else "")
            span_s = _utc_span(p.get("first_t"), p.get("last_t")) if (p.get("first_t") is not None or p.get("last_t") is not None) else ""
            out.append(
                f'<div class="pdf-acct-card{" is-comp" if p.get("is_compromised") else ""}">'
                '<div class="pdf-acct-hdr">'
                f'<div><strong class="mono" style="font-size:14px">{_e(p.get("account"))}</strong> {reasons}</div>'
                '<div class="pdf-chips">'
                f'<span class="pdf-chip"><b>OK:</b> {_num(p.get("ok"))}</span>'
                f'<span class="pdf-chip"><b>Failed:</b> {_num(p.get("bad"))}</span>'
                + (f'<span class="pdf-badge {"b-high" if p.get("after_lock") else "b-medium"}">{_num(p.get("locked"))} locked'
                   f'{" · OK after" if p.get("after_lock") else ""}</span>' if p.get("locked") else "")
                + (f'<span class="pdf-chip">{_e(rate_s)}</span>' if rate_s else "")
                + (f'<span class="pdf-chip"><b>Span:</b> {_e(span_s)}</span>' if span_s else "")
                + '</div></div>'
            )

            acts = p.get("actions") or []
            asrcs = p.get("activity_sources") or []
            if acts:
                out.append('<h4>What This Account Checked / Accessed (Cross-Log Actions)</h4>'
                           '<table class="pdf-tbl"><thead><tr>'
                           '<th>Log Source</th><th>Action</th><th>Objects / Interpreted Summary</th><th>Count</th>'
                           '</tr></thead><tbody>')
                for a in acts[:12]:
                    objs = " · ".join(a.get("objects") or [])
                    desc = " — ".join(x for x in [a.get("summary") or "", objs] if x) or (a.get("sig") or "—")
                    smp = (f'<div class="pdf-raw-snip"><code>{_e(a["sample_raw"])}</code></div>'
                           if a.get("sample_raw") else "")
                    out.append(
                        f'<tr><td class="mono small">{_e(a.get("source"))}</td>'
                        f'<td><span class="pdf-badge b-src">{_e(a.get("action") or a.get("fam") or "event")}</span></td>'
                        f'<td>{_e(desc)}{smp}</td>'
                        f'<td class="mono">{_num(a.get("count"))}</td></tr>'
                    )
                out.append('</tbody></table>')
            elif asrcs:
                out.append('<h4>Log Sources Mentioning Account</h4>'
                           '<table class="pdf-tbl"><thead><tr>'
                           '<th>Log Source</th><th>Events</th><th>Span (UTC)</th><th>Sample</th>'
                           '</tr></thead><tbody>')
                for s in asrcs:
                    smp_s = ""
                    if s.get("samples"):
                        st, ssum, sraw = s["samples"][0]
                        smp_s = _e(ssum or sraw)
                    out.append(
                        f'<tr><td class="mono small">{_e(s.get("source"))}</td>'
                        f'<td class="mono">{_num(s.get("events"))}</td>'
                        f'<td class="mono small">{_e(_utc(s.get("t0")))} → {_e(_utc(s.get("t1")))}</td>'
                        f'<td class="small">{smp_s or "—"}</td></tr>'
                    )
                out.append('</tbody></table>')

            tgts = p.get("targets") or []
            if tgts:
                t_tot = max(len(tgts), int(p.get("targets_total") or len(tgts)))
                shown_tgts = tgts[:12]
                t_more = max(0, t_tot - len(shown_tgts))
                more_s = f' <span class="pdf-muted">(+{t_more} more)</span>' if t_more else ""
                out.append(f'<h4>Targets &amp; Services Logged Into ({t_tot}){more_s}</h4>'
                           '<table class="pdf-tbl"><thead><tr>'
                           '<th>Target / Host</th><th>OK</th><th>Fail</th><th>Lock</th>'
                           '<th>Sources</th><th>Program / OS User</th><th>Auth / Via / Failure Codes</th>'
                           '</tr></thead><tbody>')
                for t in shown_tgts:
                    prog_s = " · ".join(x for x in [t.get("programs"), ("OS: " + t["os_users"]) if t.get("os_users") else ""] if x) or "—"
                    det_s = " · ".join(x for x in [t.get("auth"), t.get("via"), t.get("privileges"),
                                                   ("fail: " + t["codes"]) if t.get("codes") else ""] if x) or "—"
                    out.append(
                        f'<tr><td class="mono"><strong>{_e(t.get("label"))}</strong></td>'
                        f'<td class="mono">{_num(t.get("ok"))}</td>'
                        f'<td class="mono">{_num(t.get("bad"))}</td>'
                        f'<td class="mono">{_num(t.get("locked"))}{" · OK after" if t.get("after_lock") else ""}</td>'
                        f'<td class="mono small">{_e(t.get("sources") or "—")}</td>'
                        f'<td class="mono small">{_e(prog_s)}</td>'
                        f'<td class="mono small">{_e(det_s)}</td></tr>'
                    )
                out.append('</tbody></table>')

            co = p.get("co_entities") or []
            if co:
                out.append('<div class="pdf-chips" style="margin-top:6px"><span class="pdf-muted">Co-occurring entities:</span> ' + "".join(
                    f'<span class="pdf-chip">{_e(c["typ"])}: {_e(c["value"])} ({_num(c["count"])})</span>'
                    for c in co
                ) + '</div>')
            if hs.get("top_hours"):
                out.append('<div class="pdf-chips" style="margin-top:5px"><span class="pdf-muted">Busiest hours (UTC):</span> ' + "".join(
                    f'<span class="pdf-chip"><b>{_e(_utc_short(h))}:</b> {_num(ok)} OK'
                    f'{(", " + _num(bad) + " fail") if bad else ""}{(f", {lk} lock") if lk else ""}</span>'
                    for h, ok, bad, lk in hs["top_hours"][:6]
                ) + '</div>')
            out.append('</div>')
    else:
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Account</th><th>Host</th><th>OK</th><th>Fail</th><th>Lock</th><th>Via</th><th>Codes</th><th>Sources</th>'
                   '</tr></thead><tbody>')
        for r in rows[:40]:
            out.append(
                f'<tr><td class="mono">{_e(r.get("account"))}</td><td class="mono">{_e(r.get("host"))}</td>'
                f'<td class="mono">{_num(r.get("ok"))}</td><td class="mono">{_num(r.get("bad"))}</td>'
                f'<td class="mono">{_num(r.get("locked"))}</td><td class="mono small">{_e(r.get("via") or "—")}</td>'
                f'<td class="mono small">{_e(r.get("codes") or "—")}</td><td class="mono small">{_e(r.get("sources") or "—")}</td></tr>'
            )
        out.append('</tbody></table>')

    out.append('</section>')
    return "\n".join(out), (len(profs) or len(rows))


def _sec_key_events(snap, marked_set):
    from voyager.analyzers import incident as inc_mod
    from voyager.analyzers.incident import workspace as ws_mod
    rows = []
    for ep in (snap.get("episodes") or []):
        if ep.get("state") == "base" or ep.get("id") in marked_set:
            continue
        for ev in (ep.get("events") or [])[:15]:
            t = ev[0] if len(ev) > 0 else ep.get("t")
            h = ev[1] if len(ev) > 1 else ""
            raw = ev[2] if len(ev) > 2 else ""
            summary = ev[3] if len(ev) > 3 else ""
            fields = dict(ev[4]) if len(ev) > 4 and isinstance(ev[4], dict) else {}
            # Re-interpret raw JSON/auditd/Suricata/Cloud OCSF events on the fly when older snapshots lacked
            # full `command` or stored SYSCALL.ARGV pointer addresses (`0x55bf...`)
            is_ptr_cmd = bool(fields.get("command") and re.fullmatch(r"(?:0x[0-9a-fA-F]{4,}\s*)+", str(fields["command"]).strip()))
            if raw and (is_ptr_cmd or not fields.get("command")) and (
                '"EXECVE"' in raw or '"PROCTITLE"' in raw or '"SYSCALL"' in raw or '"event_type"' in raw
                or "CommandLine" in raw or "ExecuteCommand" in raw or '"category_name"' in raw
                or ('"api"' in raw and "command" in raw)
            ):
                new_sum, new_f = ws_mod._interpret_event(raw, h or "", ep.get("headline") or "")
                if new_sum:
                    summary = new_sum
                if new_f:
                    fields = {**fields, **new_f}
                if is_ptr_cmd and not (new_f and new_f.get("command")):
                    fields.pop("command", None)
            if fields.get("command"):
                fields["command"] = inc_mod.mask(str(fields["command"]))
            rows.append((t or 0, ep["id"], ep.get("sev") or "low", ep.get("source") or "", h or "—",
                         inc_mod.mask(summary or ep.get("headline") or ""), fields, inc_mod.mask(raw) if raw else "",
                         ep.get("ids_matches") or [], ep.get("cmd_matches") or []))
    if not rows:
        return "", 0
    rows.sort(key=lambda r: r[0])
    # Aggregate identical repeated events (same episode, host, interpreted summary, and command) with exact count & span
    agg = {}
    agg_order = []
    for t, eid, sev, src, host, summary, fields, raw, ids_m, cmd_m in rows:
        cmd_k = str(fields.get("command") or "").strip()
        key = (eid, host, summary, cmd_k)
        cur = agg.get(key)
        if cur is None:
            cur = agg[key] = {
                "t0": t, "t1": t, "count": 1, "eid": eid, "sev": sev, "src": src, "host": host,
                "summary": summary, "fields": fields, "raw": raw, "ids_m": ids_m, "cmd_m": cmd_m,
            }
            agg_order.append(cur)
        else:
            cur["count"] += 1
            if t and (not cur["t0"] or t < cur["t0"]):
                cur["t0"] = t
            if t and t > (cur["t1"] or 0):
                cur["t1"] = t
    shown = agg_order[:80]
    hdr_cnt = f"{len(shown)} distinct" + (f" ({len(rows):,} total)" if len(rows) > len(shown) else "")
    out = [f'<section class="pdf-sec pdf-break" id="sec-events"><h2>Key Interpreted Events ({hdr_cnt})</h2>',
           '<table class="pdf-tbl"><thead><tr>'
           '<th>Time (UTC)</th><th>Ep</th><th>Sev</th><th>Log Source</th><th>Host</th><th>Interpreted Event &amp; Full Command</th>'
           '</tr></thead><tbody>']
    for item in shown:
        t0, t1, cnt = item["t0"], item["t1"], item["count"]
        eid, sev, src, host = item["eid"], item["sev"], item["src"], item["host"]
        summary, fields, raw = item["summary"], item["fields"], item["raw"]
        cmd_val = str(fields.get("command") or "").strip()
        cmd_html = (f'<div class="pdf-cmd-box"><span class="pdf-cmd-lbl">CMD</span><code>{_e(cmd_val)}</code></div>'
                    if cmd_val else "")
        corr_chips = _group_corr_html(item["ids_m"], item["cmd_m"])
        f_chips = "".join(
            f'<span class="pdf-chip"><b>{_e(k)}=</b>{_e(v)}</span>'
            for k, v in list(fields.items())
            if k != "command"
        )
        all_chips = (corr_chips + " " + f_chips).strip()
        # Keep full raw commands/events untruncated while compacting giant numeric token-ID arrays (e.g. LLM debug logs)
        clean_raw = _NUM_ARRAY_RE.sub("[…numeric array omitted…]", raw) if raw else ""
        raw_html = (f'<div class="pdf-raw-snip"><code>{_e(clean_raw)}</code></div>' if clean_raw else "")
        time_txt = _utc(t0, True) + (f"<br><span class='pdf-muted'>→ {_e(_utc(t1, True))}</span>" if cnt > 1 and t1 and t1 != t0 else "")
        cnt_badge = f' <span class="pdf-badge b-chain">{cnt:,}×</span>' if cnt > 1 else ""
        out.append(
            f'<tr><td class="mono small">{time_txt}</td>'
            f'<td class="mono">{_ep_link(eid)}</td>'
            f'<td><span class="pdf-badge b-{_e(sev)}">{_e(sev.upper())}</span>{cnt_badge}</td>'
            f'<td class="mono small">{_e(_trunc(src, 28))}</td>'
            f'<td class="mono small">{_e(host)}</td>'
            f'<td><div class="pdf-ev-sum">{_e(summary)}</div>'
            + cmd_html
            + (f'<div class="pdf-chips">{all_chips}</div>' if all_chips else "")
            + raw_html + '</td></tr>'
        )
    out.append('</tbody></table></section>')
    return "\n".join(out), len(rows)


def _sec_http_network(snap):
    ha = snap.get("http_analysis") or {}
    items = ha.get("items") or []
    if not items:
        return "", 0
    st = ha.get("stats") or {}
    stages = st.get("stages") or {}
    h_lo, h_hi = (st.get("t0"), st.get("t1")) if (st.get("t0") is not None or st.get("t1") is not None) else _span_bounds(items)
    h_win = f'<p class="ws-marks-note">Activity Window (UTC): {_e(_utc_span(h_lo, h_hi))}</p>' if (h_lo is not None or h_hi is not None) else ""
    page_note = f'<p class="ws-marks-note">Showing top 50 of {len(items):,} matched payloads (display paging only; all eligible records were scanned).</p>' if len(items) > 50 else ""
    out = [f'<section class="pdf-sec pdf-break" id="sec-http"><h2>HTTP &amp; Network Payload Analysis ({len(items)})</h2>',
           '<div class="pdf-chips" style="margin-bottom:10px">'
           f'<span class="pdf-badge b-high">Exploitation: {_num(stages.get("exploitation", 0))}</span>'
           f'<span class="pdf-badge b-high">Extraction: {_num(stages.get("extraction", 0))}</span>'
           f'<span class="pdf-badge b-medium">Enumeration: {_num(stages.get("enumeration", 0))}</span>'
           f'<span class="pdf-badge b-low">Probing: {_num(stages.get("probing", 0))}</span>'
           '</div>',
           h_win, page_note,
           '<table class="pdf-tbl"><thead><tr>'
           '<th>Stage</th><th>Sev</th><th>Category</th><th>Window (UTC)</th><th>Target / Pattern</th><th>Source IP</th><th>Count</th>'
           '</tr></thead><tbody>']
    for it in items[:50]:
        sev = it.get("sev") or "low"
        site = it.get("site") or it.get("target") or it.get("url") or ""
        uri_path = it.get("uri_path") or ""
        tgt = (site + uri_path) or "—"
        pat = it.get("decoded") or it.get("pattern") or it.get("sample") or ""
        if it.get("param") and pat:
            pat = f"{it['param']} = {pat}"
        cat_lbl = it.get("category_label") or it.get("category") or "—"
        src_ips = ", ".join(it.get("source_ips") or []) or it.get("src_ip") or "—"
        reqs = it.get("requests") if it.get("requests") is not None else (it.get("count") or 1)
        out.append(
            f'<tr><td><span class="pdf-badge b-src">{_e(it.get("stage") or "—")}</span></td>'
            f'<td><span class="pdf-badge b-{_e(sev)}">{_e(sev.upper())}</span></td>'
            f'<td class="mono small">{_e(cat_lbl)}</td>'
            f'<td class="mono small">{_e(_utc_span(it.get("t0"), it.get("t1")))}</td>'
            f'<td class="mono small"><strong>{_e(tgt)}</strong>'
            + (f'<div class="pdf-raw-snip"><code>{_e(pat)}</code></div>' if pat else "")
            + '</td>'
            f'<td class="mono small">{_e(src_ips)}</td>'
            f'<td class="mono">{_num(reqs)}</td></tr>'
        )
    out.append('</tbody></table></section>')
    return "\n".join(out), len(items)


def _sec_windows_powershell(snap, scrub):
    wa = snap.get("windows_analysis") or {}
    groups = wa.get("powershell_groups") or []
    chains = wa.get("logon_chains") or []
    al_rows = wa.get("applocker") or []
    if not groups and not chains and not al_rows:
        return "", 0
    st = wa.get("stats") or {}
    ps_lo, ps_hi = (st.get("t0"), st.get("t1")) if (st.get("t0") is not None or st.get("t1") is not None) else _span_bounds(groups + chains + al_rows)
    ps_win = f' · Window: {_e(_utc_span(ps_lo, ps_hi))}' if (ps_lo is not None or ps_hi is not None) else ""
    out = ['<section class="pdf-sec pdf-break" id="sec-powershell">'
           '<h2>PowerShell &amp; Windows Execution Analysis</h2>']
    out.append(
        f'<p class="ws-marks-note">Scanned {int(st.get("total_windows_events") or 0):,} Windows events · '
        f'{int(st.get("ps_events") or 0):,} PowerShell events grouped into {len(groups):,} templates · '
        f'{int(st.get("decoded_payloads") or 0):,} decoded · '
        f'{len(chains):,} LogonId → execution chains ({int(st.get("remote_ps_sessions") or 0):,} remote) · '
        f'{int(st.get("applocker_blocked") or 0):,} AppLocker blocked/audit{ps_win}.</p>'
    )
    if groups:
        out.append('<h3>PowerShell Payloads (Deduplicated by Template · Signal First)</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Sev</th><th>Runs</th><th>Window (UTC)</th><th>Intent &amp; Summary</th>'
                   '<th>Decoded / Effective Payload</th><th>Accounts &amp; Hosts</th></tr></thead><tbody>')
        for g in groups:
            sev = str(g.get("severity") or "info")
            cats = ", ".join(c.replace("_", " ") for c in (g.get("categories") or []))
            summ = scrub(g.get("summary") or "PowerShell execution")
            eff = scrub((g.get("effective_text") or g.get("sample_cmd") or "")[:900])
            dec_tag = f' <strong>[DECODED ×{len(g.get("decoded") or [])}]</strong>' if g.get("decoded") else ""
            al_tag = ' <strong>[APPLOCKER BLOCK]</strong>' if g.get("applocker_blocked") else ""
            accts_hosts = _e(scrub(", ".join(g.get("accounts") or []) or "—")) + "<br>" + _e(scrub(", ".join(g.get("hosts") or []) or "—"))
            out.append(
                f'<tr><td><span class="pdf-b {sev}">{_e(sev.upper())}</span></td>'
                f'<td class="mono">{int(g.get("count") or 1)}×</td>'
                f'<td class="mono small">{_e(_utc_span(g.get("t0"), g.get("t1"), sec=True))}</td>'
                f'<td>{_e(cats)}{dec_tag}{al_tag}<br>{_e(summ)}</td>'
                f'<td class="mono" style="word-break:break-all">{_e(eff)}</td>'
                f'<td class="mono">{accts_hosts}</td></tr>'
            )
        out.append('</tbody></table>')
    if chains:
        out.append('<h3>Logon → Execution Chains (Correlated by LogonId)</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Sev</th><th>Account &amp; Host</th><th>Logon Origin</th><th>Commands Executed</th></tr></thead><tbody>')
        for ch in chains:
            sev = str(ch.get("max_sev") or "info")
            origin = _e(scrub(ch.get("src_ip") or "local"))
            if ch.get("logon_type_label"):
                origin += f" ({_e(ch['logon_type_label'])})"
            cmds_parts = []
            for ex in (ch.get("executions") or []):
                ex_t = f"[{_utc(ex.get('t'), True)}] " if ex.get("t") is not None else ""
                cmds_parts.append(_e(ex_t + scrub((ex.get("effective_text") or ex.get("command") or "")[:360])))
            cmds_html = "<br>".join(cmds_parts)
            logon_t = f"<br>Logon: {_e(_utc(ch.get('t_logon'), True))}" if ch.get("t_logon") is not None else ""
            out.append(
                f'<tr><td><span class="pdf-b {sev}">{_e(sev.upper())}</span></td>'
                f'<td class="mono">{_e(scrub(ch.get("account") or "—"))} @ {_e(scrub(ch.get("host") or "—"))}<br>'
                f'LogonId {_e(ch.get("logon_id") or "—")}{logon_t}</td>'
                f'<td class="mono">{origin}</td>'
                f'<td class="mono" style="word-break:break-all">{cmds_html}</td></tr>'
            )
        out.append('</tbody></table>')
    if al_rows:
        out.append('<h3>AppLocker Script &amp; Blocked Executions</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Verdict</th><th>Policy</th><th>Window (UTC)</th><th>File Path</th><th>Rule</th><th>Count</th>'
                   '</tr></thead><tbody>')
        for r in al_rows:
            v = str(r.get("verdict") or "")
            bcls = "high" if v == "blocked" else ("medium" if v == "would_block" else "low")
            out.append(
                f'<tr><td><span class="pdf-b {bcls}">{_e(v.upper() or "—")}</span></td>'
                f'<td class="mono">{_e(r.get("policy") or "—")}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1"), sec=True))}</td>'
                f'<td class="mono small">{_e(scrub(r.get("file_path") or "—"))}</td>'
                f'<td>{_e(scrub(r.get("rule") or "—"))}</td>'
                f'<td class="mono">{int(r.get("count") or 1):,}</td></tr>'
            )
        out.append('</tbody></table>')
    out.append('</section>')
    return "\n".join(out), len(groups) + len(chains) + len(al_rows)


def _sec_kerberos_auth(snap, scrub):
    ka = snap.get("kerberos_analysis") or {}
    st = ka.get("stats") or {}
    findings = ka.get("findings") or []
    spns = ka.get("spn_targets") or []
    exps = ka.get("explicit_targets") or []
    fails = ka.get("kerb_failures") or []
    pkgs = ka.get("auth_packages") or []
    ltypes = ka.get("logon_types") or []
    encs = ka.get("encryption_breakdown") or []
    if not st.get("total_auth_events") and not findings and not spns and not exps and not fails:
        return "", 0
    k_lo, k_hi = (st.get("t0"), st.get("t1")) if (st.get("t0") is not None or st.get("t1") is not None) else _span_bounds(
        findings + spns + exps + fails + (ka.get("account_summary") or [])
    )
    k_win = f' · Window: {_e(_utc_span(k_lo, k_hi))}' if (k_lo is not None or k_hi is not None) else ""
    out = ['<section class="pdf-sec pdf-break" id="sec-kerberos">'
           '<h2>Kerberos &amp; Windows Authentication Analysis</h2>']
    out.append(
        f'<p class="ws-marks-note">Analyzed {int(st.get("total_auth_events") or 0):,} Windows auth events · '
        f'TGT (4768): {int(st.get("tgt_requests") or 0):,} · TGS (4769): {int(st.get("tgs_requests") or 0):,} · '
        f'Renewals (4770): {int(st.get("ticket_renewals") or 0):,} · '
        f'Pre-Auth Fail (4771): {int(st.get("preauth_failures") or 0):,} · '
        f'RC4: {int(st.get("rc4_tickets") or 0):,} · AES: {int(st.get("aes_tickets") or 0):,} · '
        f'Kerberos logons: {int(st.get("kerb_logons") or 0):,} · NTLM: {int(st.get("ntlm_logons") or 0):,} · '
        f'Explicit 4648: {int(st.get("explicit_4648") or 0):,} · Elevated: {int(st.get("elevated_logons") or 0):,}{k_win}.</p>'
    )
    for bs in (ka.get("blind_spots") or []):
        out.append(f'<p class="pdf-note"><strong>Visibility note:</strong> {_e(scrub(bs))}</p>')
    if findings:
        out.append(f'<h3>Kerberos &amp; Auth Attack Findings ({len(findings)})</h3>')
        out.append('<table class="pdf-tbl"><thead><tr>'
                   '<th>Sev</th><th>Finding</th><th>Window (UTC)</th><th>Count</th><th>Summary</th><th>Accounts &amp; IPs</th><th>Services / Targets</th>'
                   '</tr></thead><tbody>')
        for f in findings:
            sev = str(f.get("severity") or "medium").lower()
            accts_ips = _e(scrub(", ".join(f.get("accounts") or []) or "—")) + "<br>" + _e(scrub(", ".join(f.get("src_ips") or []) or "—"))
            svcs = _e(scrub(", ".join(f.get("services") or f.get("hosts") or []) or "—"))
            atk_tag = f' · <span class="mono">{_e(f["attack_id"])}</span>' if f.get("attack_id") else ""
            priv_tag = ("<br><strong>" + _e(", ".join(f["priv_rids"])) + "</strong>") if f.get("priv_rids") else ""
            out.append(
                f'<tr><td><span class="pdf-b {sev}">{_e(sev.upper())}</span></td>'
                f'<td><strong>{_e(f.get("title") or f.get("rule") or "")}</strong><br>'
                f'<span class="mono">{_e(f.get("rule") or "")}</span>{atk_tag}{priv_tag}</td>'
                f'<td class="mono small">{_e(_utc_span(f.get("t0"), f.get("t1"), sec=True))}</td>'
                f'<td class="mono">{int(f.get("count") or 0):,}</td>'
                f'<td>{_e(scrub(f.get("summary") or ""))}</td>'
                f'<td class="mono">{accts_ips}</td><td class="mono">{svcs}</td></tr>'
            )
        out.append('</tbody></table>')
    if pkgs or ltypes:
        if pkgs:
            out.append('<h3>Authentication Packages (4624 / 4625)</h3>')
            out.append('<table class="pdf-tbl"><thead><tr><th>Package</th><th>OK</th><th>Fail</th><th>Share</th></tr></thead><tbody>')
            for r in pkgs:
                out.append(
                    f'<tr><td class="mono">{_e(r.get("package") or "—")}</td>'
                    f'<td class="mono">{int(r.get("ok") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("fail") or 0):,}</td>'
                    f'<td class="mono">{_e(str(r.get("pct")) + "%" if r.get("pct") is not None else "—")}</td></tr>'
                )
            out.append('</tbody></table>')
        if ltypes:
            out.append('<h3>Logon Types &amp; Elevation</h3>')
            out.append('<table class="pdf-tbl"><thead><tr><th>Type</th><th>OK</th><th>Fail</th><th>Kerberos</th><th>NTLM</th><th>Elevated</th></tr></thead><tbody>')
            for r in ltypes:
                out.append(
                    f'<tr><td class="mono">{_e(str(r.get("code") or "?"))} · {_e(r.get("label") or "Other")}</td>'
                    f'<td class="mono">{int(r.get("ok") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("fail") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("kerberos") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("ntlm") or 0):,}</td>'
                    f'<td class="mono">{int(r.get("elevated") or 0):,}</td></tr>'
                )
            out.append('</tbody></table>')
    if encs:
        out.append('<h3>Kerberos Ticket Encryption Profile (4768 / 4769)</h3>')
        out.append('<table class="pdf-tbl"><thead><tr><th>Code</th><th>Algorithm</th><th>Risk</th><th>TGT</th><th>TGS</th><th>Total</th></tr></thead><tbody>')
        for r in encs:
            rk = str(r.get("risk") or "unknown")
            bcls = "high" if rk in ("critical", "weak") else "low"
            out.append(
                f'<tr><td class="mono">{_e(r.get("code") or "—")}</td>'
                f'<td class="mono">{_e(r.get("label") or "—")}</td>'
                f'<td><span class="pdf-b {bcls}">{_e(rk.upper())}</span></td>'
                f'<td class="mono">{int(r.get("tgt") or 0):,}</td>'
                f'<td class="mono">{int(r.get("tgs") or 0):,}</td>'
                f'<td class="mono">{int(r.get("total") or 0):,}</td></tr>'
            )
        out.append('</tbody></table>')
    if spns:
        out.append(f'<h3>Kerberos Service Tickets / SPNs Accessed (4769 · {len(spns)})</h3>')
        out.append('<table class="pdf-tbl"><thead><tr><th>SPN / Service</th><th>Account</th><th>Window (UTC)</th><th>Count</th><th>RC4</th><th>AES</th><th>Source IPs</th></tr></thead><tbody>')
        for r in spns:
            out.append(
                f'<tr><td class="mono">{_e(scrub(r.get("service") or "—"))}</td>'
                f'<td class="mono">{_e(scrub(r.get("account") or "—"))}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1")))}</td>'
                f'<td class="mono">{int(r.get("count") or 0):,}</td>'
                f'<td class="mono">{int(r.get("rc4_count") or 0):,}</td>'
                f'<td class="mono">{int(r.get("aes_count") or 0):,}</td>'
                f'<td class="mono">{_e(scrub(", ".join(r.get("src_ips") or []) or "—"))}</td></tr>'
            )
        out.append('</tbody></table>')
    if exps:
        out.append(f'<h3>Explicit Credential Destinations (Event 4648 · {len(exps)})</h3>')
        out.append('<table class="pdf-tbl"><thead><tr><th>Target Server</th><th>Process</th><th>Subject → Target</th><th>Window (UTC)</th><th>Count</th></tr></thead><tbody>')
        for r in exps:
            who = _e(scrub(r.get("subject_account") or "—")) + " → " + _e(scrub(r.get("target_account") or "—"))
            out.append(
                f'<tr><td class="mono">{_e(scrub(r.get("target_server") or "—"))}</td>'
                f'<td class="mono">{_e(scrub(r.get("process") or "—"))}</td>'
                f'<td class="mono">{who}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1")))}</td>'
                f'<td class="mono">{int(r.get("count") or 0):,}</td></tr>'
            )
        out.append('</tbody></table>')
    if fails:
        out.append(f'<h3>Decoded Kerberos Failures (4771 / 4768 / 4769 · {len(fails)})</h3>')
        out.append('<table class="pdf-tbl"><thead><tr><th>Event</th><th>Status &amp; Meaning</th><th>Account</th><th>Window (UTC)</th><th>Source IPs</th><th>Count</th></tr></thead><tbody>')
        for r in fails:
            st_lbl = _e(str(r.get("status_code") or "")) + " · " + _e(str(r.get("status_name") or "")) + "<br>" + _e(str(r.get("meaning") or ""))
            out.append(
                f'<tr><td class="mono">{_e(str(r.get("event_id") or "—"))}</td>'
                f'<td class="mono">{st_lbl}</td>'
                f'<td class="mono">{_e(scrub(r.get("account") or "—"))}</td>'
                f'<td class="mono small">{_e(_utc_span(r.get("t0"), r.get("t1")))}</td>'
                f'<td class="mono">{_e(scrub(", ".join(r.get("src_ips") or []) or "—"))}</td>'
                f'<td class="mono">{int(r.get("count") or 0):,}</td></tr>'
            )
        out.append('</tbody></table>')
    out.append('</section>')
    return "\n".join(out), len(findings) + len(spns) + len(exps)


def _sec_indicators_and_scope(snap):
    inds = snap.get("indicators") or []
    scope = snap.get("scope") or []
    if not inds and not scope:
        return "", 0
    out = ['<section class="pdf-sec pdf-break" id="sec-scope"><h2>Signal Indicators &amp; Investigation Scope</h2>']
    if inds:
        out.append(f'<h3>Signal Indicators ({len(inds)})</h3>'
                   '<table class="pdf-tbl"><thead><tr>'
                   '<th>Type</th><th>Values</th><th>Episodes</th><th>First Seen (UTC)</th>'
                   '</tr></thead><tbody>')
        for r in inds[:60]:
            out.append(
                f'<tr><td><span class="pdf-badge b-src">{_e(r.get("typ"))}</span></td>'
                f'<td class="mono small">{_e(", ".join(r.get("values") or []))}</td>'
                f'<td class="mono small"><div class="pdf-chips">{_ep_links(r.get("episodes") or [])}</div></td>'
                f'<td class="mono small">{_e(_utc(r.get("first")))}</td></tr>'
            )
        out.append('</tbody></table>')
    if scope:
        out.append('<h3>Scope, Criteria &amp; Methodology</h3><table class="pdf-tbl"><tbody>')
        for s in scope:
            out.append(f'<tr><th style="width:220px;text-align:left">{_e(s.get("label"))}</th>'
                       f'<td class="small">{_e(s.get("text"))}</td></tr>')
        out.append('</tbody></table>')
    out.append('</section>')
    return "\n".join(out), len(inds)


# ── Page Shell (CSS + Minimal Print Toolbar JS) ───────────────────────────────

PDF_CSS = """
@page { size: A4; margin: 14mm 12mm; }
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0; padding: 0 24px 36px; background: #f1f5f9; color: #0f172a;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  font-size: 12.5px; line-height: 1.48;
}
.pdf-page { max-width: 1020px; margin: 0 auto; background: #ffffff; padding: 24px 28px 34px; box-shadow: 0 4px 24px rgba(15,23,42,.08); }
.ws-print-bar {
  position: sticky; top: 0; z-index: 99; display: flex; align-items: center; justify-content: space-between;
  flex-wrap: wrap; gap: 10px; padding: 10px 20px; margin: 0 -24px 18px;
  background: #0f172a; color: #e2e8f0; border-bottom: 1px solid #334155; font-size: 12.5px;
}
.ws-print-ctrls { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.ws-print-bar label { display: inline-flex; align-items: center; gap: 5px; cursor: pointer; color: #cbd5e1; font-size: 12px; }
.ws-print-bar button {
  background: #0284c7; color: #ffffff; border: 0; border-radius: 6px;
  padding: 6px 14px; font-weight: 600; cursor: pointer; font-size: 12.5px;
}
.ws-print-bar button.sec { background: #1e293b; border: 1px solid #475569; color: #e2e8f0; padding: 5px 10px; font-size: 12px; }
.ws-print-bar button:hover { filter: brightness(1.12); }

/* Cover Page */
.pdf-cover-page {
  min-height: 760px; display: flex; flex-direction: column; justify-content: space-between;
  padding: 22px 6px 12px; border-top: 6px solid #0f172a;
}
.pdf-brand { font-family: ui-monospace, monospace; font-size: 14px; color: #475569; margin-bottom: 18px; }
.pdf-brand b { color: #0284c7; }
.pdf-eyebrow, .pdf-sec-kicker { font-size: 10.5px; font-weight: 800; letter-spacing: .14em; color: #0284c7; }
.pdf-cover-title { margin: 8px 0 12px; font-size: 30px; line-height: 1.18; color: #0f172a; }
.pdf-cover-lead { font-size: 14px; color: #334155; max-width: 780px; margin: 0 0 18px; padding-left: 12px; border-left: 3px solid #0284c7; }
.pdf-cover-meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin: 14px 0; }
.pdf-cover-meta-card { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px; padding: 10px 12px; }
.pdf-cover-meta-card.pdf-span-2 { grid-column: 1 / -1; }
.pdf-meta-k { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em; color: #64748b; margin-bottom: 4px; }
.pdf-meta-v { font-size: 12.5px; font-weight: 600; color: #0f172a; }
.pdf-cover-foot {
  margin-top: 24px; padding-top: 12px; border-top: 1px solid #cbd5e1;
  font-size: 10px; font-weight: 700; letter-spacing: .12em; color: #64748b; text-align: center;
}

/* Table of Contents / Index */
.pdf-toc { list-style: none; margin: 12px 0 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }
.pdf-toc-link {
  display: flex; align-items: center; gap: 12px; text-decoration: none; color: inherit;
  padding: 10px 14px; background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px;
}
.pdf-toc-link:hover { border-color: #0284c7; background: #f0f9ff; }
.pdf-toc-num {
  flex: 0 0 32px; height: 32px; border-radius: 6px; background: #0f172a; color: #ffffff;
  font-family: ui-monospace, monospace; font-weight: 800; font-size: 13px;
  display: inline-flex; align-items: center; justify-content: center;
}
.pdf-toc-main { flex: 1; display: flex; flex-direction: column; gap: 2px; }
.pdf-toc-main strong { font-size: 13.5px; color: #0f172a; }
.pdf-toc-desc { font-size: 11.2px; color: #475569; }
.pdf-toc-badge {
  font-family: ui-monospace, monospace; font-size: 10.5px; font-weight: 700;
  background: #e2e8f0; color: #1e293b; border-radius: 5px; padding: 3px 8px; white-space: nowrap;
}

h1 { margin: 4px 0 8px; font-size: 22px; color: #0f172a; }
h2 { margin: 16px 0 10px; padding-bottom: 5px; border-bottom: 1.5px solid #cbd5e1; font-size: 17px; color: #0f172a; break-after: avoid; }
h3 { margin: 14px 0 7px; font-size: 13.5px; color: #1e293b; break-after: avoid; }
h4 { margin: 10px 0 5px; font-size: 11.5px; text-transform: uppercase; letter-spacing: .05em; color: #0284c7; break-after: avoid; }
.ws-marks-note { font-style: italic; color: #64748b; font-size: 11.5px; margin: 6px 0 10px; }

.pdf-kpi-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 8px; margin: 12px 0 16px; }
.pdf-kpi { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 7px; padding: 10px 8px; text-align: center; }
.pdf-kpi.hi { border-color: #fca5a5; background: #fef2f2; }
.pdf-kpi.ac { border-color: #7dd3fc; background: #f0f9ff; }
.pdf-kpi-v { font-size: 19px; font-weight: 800; font-family: ui-monospace, monospace; color: #0f172a; }
.pdf-kpi.hi .pdf-kpi-v { color: #b91c1c; }
.pdf-kpi.ac .pdf-kpi-v { color: #0369a1; }
.pdf-kpi-l { font-size: 10px; color: #475569; text-transform: uppercase; letter-spacing: .04em; margin-top: 2px; }

.pdf-ans-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin-bottom: 12px; }
.pdf-ans {
  background: #f8fafc; border: 1px solid #cbd5e1; border-left: 4px solid #64748b;
  border-radius: 6px; padding: 9px 11px; break-inside: avoid;
}
.pdf-ans.sev-high { border-left-color: #dc2626; background: #fffafb; }
.pdf-ans.sev-medium { border-left-color: #d97706; background: #fffdf5; }
.pdf-ans.sev-info { border-left-color: #0284c7; }
.pdf-ans-lbl { font-size: 10px; font-weight: 800; text-transform: uppercase; letter-spacing: .06em; color: #475569; }
.pdf-ans-head { font-size: 13px; font-weight: 700; color: #0f172a; margin: 3px 0 5px; }
.pdf-ans-list { margin: 5px 0 0; padding-left: 16px; font-size: 11.8px; color: #1e293b; }
.pdf-ans-list li { margin-bottom: 3px; }
.pdf-act-list { margin: 6px 0 0; padding-left: 18px; font-size: 12px; }
.pdf-act-list li { margin-bottom: 5px; }

.pdf-vis-block { margin: 12px 0 16px; break-inside: avoid; }
.pdf-vis-hdr { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
.pdf-legend { display: flex; gap: 10px; font-size: 10.5px; color: #475569; }
.pdf-legend i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; margin-right: 4px; vertical-align: -1px; }
.pdf-svg, .pdf-mini-svg { width: 100%; height: auto; display: block; }
.pdf-live-shot img { width: 100%; max-height: 460px; object-fit: contain; border-radius: 8px; border: 1px solid #cbd5e1; background: #0b0e17; display: block; }
.pdf-caption { font-size: 10.5px; color: #64748b; font-style: italic; margin-top: 4px; }

.pdf-spike-grid { display: flex; flex-direction: column; gap: 10px; }
.pdf-spike-card {
  display: grid; grid-template-columns: 330px 1fr; gap: 12px; align-items: start;
  background: #ffffff; border: 1px solid #cbd5e1; border-left: 4px solid #64748b;
  border-radius: 6px; padding: 9px 11px; break-inside: avoid;
}
.pdf-spike-card.sev-high { border-left-color: #dc2626; }
.pdf-spike-card.sev-medium { border-left-color: #d97706; }
.pdf-spike-title { font-size: 13px; font-weight: 700; color: #0f172a; margin: 4px 0 2px; }
.pdf-spike-time { font-family: ui-monospace, monospace; font-size: 10.5px; color: #475569; margin-bottom: 4px; }
.pdf-spike-sum { font-size: 11.8px; color: #1e293b; margin-bottom: 5px; }
.pdf-spike-meta { font-size: 11px; color: #334155; margin-top: 4px; display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }

.pdf-ep {
  background: #ffffff; border: 1px solid #cbd5e1; border-left: 4px solid #64748b;
  border-radius: 6px; padding: 8px 10px; margin-bottom: 7px; break-inside: avoid; scroll-margin-top: 58px;
}
.pdf-ep:target { outline: 2px solid #0284c7; background: #f0f9ff; }
.pdf-ep.sev-high { border-left-color: #dc2626; }
.pdf-ep.sev-medium { border-left-color: #d97706; }
.pdf-ep.ws-marked { opacity: .55; }
.pdf-card-top { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.pdf-ep-title { font-weight: 700; color: #0f172a; font-size: 12.5px; }
.pdf-ep-time { margin-left: auto; font-family: ui-monospace, monospace; font-size: 10.5px; color: #64748b; }
.pdf-ep-sum { font-size: 11.8px; color: #334155; margin-top: 4px; }
.pdf-ep-foot { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: #475569; margin-top: 4px; align-items: center; }

.pdf-cred-hdr { padding: 5px 9px; border-radius: 5px; font-size: 12.5px; }
.pdf-cred-hdr.hdr-high { background: #fef2f2; color: #991b1b; border-left: 4px solid #dc2626; }
.pdf-cred-hdr.hdr-med { background: #fffbeb; color: #92400e; border-left: 4px solid #d97706; }
.pdf-cred-hdr.hdr-low { background: #f1f5f9; color: #334155; border-left: 4px solid #64748b; }
.cred-secret { background: #fef2f2; color: #991b1b; padding: 2px 5px; border-radius: 4px; font-family: ui-monospace, monospace; font-weight: 700; word-break: break-all; }
.pdf-code { background: #f1f5f9; color: #0f172a; padding: 1px 4px; border-radius: 3px; font-family: ui-monospace, monospace; font-size: 11px; word-break: break-all; }

.pdf-acct-card {
  border: 1px solid #cbd5e1; border-left: 4px solid #0284c7; border-radius: 7px;
  padding: 10px 12px; margin-bottom: 12px; background: #ffffff; break-inside: avoid;
}
.pdf-acct-card.is-comp { border-left-color: #dc2626; background: #fffcfc; }
.pdf-acct-hdr { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; padding-bottom: 6px; border-bottom: 1px solid #e2e8f0; }
.pdf-callout { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 6px; padding: 8px 10px; font-size: 12px; }

.pdf-tbl { width: 100%; border-collapse: collapse; margin: 6px 0 10px; font-size: 11.2px; }
.pdf-tbl th, .pdf-tbl td { border: 1px solid #cbd5e1; padding: 5px 7px; text-align: left; vertical-align: top; }
.pdf-tbl th { background: #f1f5f9; color: #1e293b; font-weight: 700; font-size: 10.5px; text-transform: uppercase; letter-spacing: .03em; }
.pdf-tbl tr { break-inside: avoid; }
.pdf-cmd-box {
  margin-top: 4px; padding: 5px 8px; background: #0f172a; color: #e2e8f0;
  border-radius: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10.8px;
  white-space: pre-wrap; word-break: break-word;
}
.pdf-cmd-lbl {
  display: inline-block; background: #0284c7; color: #ffffff; font-size: 9px; font-weight: 800;
  padding: 0 4px; border-radius: 3px; margin-right: 6px; vertical-align: 1px;
}
.pdf-raw-snip {
  margin-top: 4px; padding: 4px 6px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 4px;
  font-size: 9.8px; white-space: pre-wrap; word-break: break-word; color: #334155;
}
body.hide-raw .pdf-raw-snip { display: none; }
.pdf-ev-sum { font-weight: 600; color: #0f172a; word-break: break-word; }

.pdf-chips { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; margin-top: 4px; }
.pdf-chip { display: inline-block; font-family: ui-monospace, monospace; font-size: 10px; background: #e2e8f0; color: #1e293b; border-radius: 4px; padding: 1px 6px; }
.pdf-chip.is-new { background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; }
a.pdf-ep-chip, .pdf-ep-chip {
  display: inline-block; font-family: ui-monospace, monospace; font-size: 10px; background: #0f172a; color: #f8fafc;
  border-radius: 4px; padding: 1px 6px; font-weight: 700; text-decoration: none;
}
a.pdf-ep-chip:hover { background: #0284c7; color: #ffffff; }
a.pdf-badge { text-decoration: none; }
a.pdf-badge:hover { filter: brightness(0.94); }
.pdf-corr-grp {
  display: inline-flex; flex-wrap: wrap; align-items: center; gap: 4px;
  padding: 2px 6px; border-radius: 5px; background: #f8fafc; border: 1px solid #cbd5e1;
}
.pdf-corr-grp.grp-ids { border-color: #fca5a5; background: #fef2f2; }
.pdf-corr-grp.grp-cmd { border-color: #93c5fd; background: #eff6ff; }
.pdf-badge { display: inline-block; font-size: 10px; font-weight: 700; border-radius: 4px; padding: 1px 6px; font-family: ui-monospace, monospace; }
.b-high { background: #fee2e2; color: #991b1b; }
.b-medium { background: #fef3c7; color: #92400e; }
.b-low { background: #e2e8f0; color: #334155; }
.b-chain { background: #dbeafe; color: #1e40af; }
.b-leak { background: #e0f2fe; color: #0369a1; border: 1px solid #bae6fd; }
.b-src { background: #f1f5f9; color: #0f172a; border: 1px solid #cbd5e1; }
.pdf-assess-sub { font-size: 9.8px; color: #475569; margin-top: 2px; line-height: 1.3; }
.pdf-gap-box {
  margin: 8px 0 12px; padding: 8px 11px; border-radius: 6px;
  background: #fffbeb; border: 1px solid #fcd34d; color: #78350f; font-size: 11.2px;
}
.pdf-gap-box ul { margin: 4px 0 0; padding-left: 16px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.small { font-size: 10.5px; }
.pdf-muted { color: #64748b; font-size: 11px; }
.pdf-chk { display: inline-block; min-width: 74px; text-align: center; font-weight: 700; font-size: 10.5px;
  padding: 2px 6px; border-radius: 4px; border: 1px solid; }
.pdf-chk-red { color: #991b1b; background: #fee2e2; border-color: #dc2626; }
.pdf-chk-green { color: #166534; background: #dcfce7; border-color: #16a34a; }
.pdf-chk-amber { color: #92400e; background: #fef3c7; border-color: #d97706; }
.pdf-chk-grey { color: #334155; background: #f1f5f9; border-color: #94a3b8; }
.pdf-chk-name { width: 260px; font-weight: 600; }
.pdf-empty { padding: 10px; color: #64748b; font-style: italic; background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 6px; }

.pdf-sec { scroll-margin-top: 56px; }
.pdf-sec.pdf-break { margin-top: 28px; padding-top: 10px; border-top: 2px dashed #e2e8f0; }

@media print {
  body { background: #ffffff !important; padding: 0 !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .pdf-page { max-width: none !important; box-shadow: none !important; padding: 0 !important; }
  .ws-print-bar { display: none !important; }
  .pdf-cover-page { min-height: 255mm; }
  .pdf-sec.pdf-break { margin-top: 0 !important; padding-top: 0 !important; border-top: 0 !important; break-before: page; page-break-before: always; }
  .pdf-ans, .pdf-ep, .pdf-spike-card, .pdf-vis-block, .pdf-acct-card { break-inside: avoid; }
  h1, h2, h3, h4 { break-after: avoid; }
}
"""

PDF_JS = """(function(){
  var meta = {};
  try { meta = JSON.parse(document.getElementById('pdf-meta').textContent || '{}'); } catch (e) {}
  var btn = document.getElementById('ws-do-print');
  if (btn) btn.addEventListener('click', function(){ window.print(); });
  var dlBtn = document.getElementById('ws-download-pdf');
  if (dlBtn && meta.slug) {
    dlBtn.addEventListener('click', function(){
      if (dlBtn.disabled) return;
      var origTxt = dlBtn.textContent;
      dlBtn.disabled = true;
      dlBtn.textContent = 'Generating PDF…';
      var savedPos = null;
      try {
        var rawPos = localStorage.getItem('voyager-ws-pos-v3-' + meta.slug);
        if (rawPos) savedPos = JSON.parse(rawPos);
      } catch (e) {}
      var payload = {
        positions: savedPos || {},
        show_raw: rawChk ? Boolean(rawChk.checked) : true,
        mask_creds: maskChk ? Boolean(maskChk.checked) : false,
        include_base: baseChk ? Boolean(baseChk.checked) : false
      };
      fetch('/api/inv/' + encodeURIComponent(meta.slug) + '/workspace/export?what=pdf-file', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      }).then(function(r){
        if (!r.ok) throw new Error('HTTP ' + r.status);
        return r.blob();
      }).then(function(blob){
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = meta.slug + '-executive-report.pdf';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function(){ URL.revokeObjectURL(url); }, 30000);
      }).catch(function(err){
        alert('Direct PDF download failed: ' + (err && err.message ? err.message : err));
      }).finally(function(){
        dlBtn.disabled = false;
        dlBtn.textContent = origTxt;
      });
    });
  }

  var baseChk = document.getElementById('pdf-chk-base');
  var baseWrap = document.getElementById('pdf-baseline-wrap');
  if (baseChk && baseWrap) {
    baseChk.addEventListener('change', function(){ baseWrap.hidden = !baseChk.checked; });
  }
  // Clicking an #ep-E## link pointing to a hidden baseline episode reveals it before jumping
  document.addEventListener('click', function(ev){
    var a = ev.target && ev.target.closest ? ev.target.closest('a[href^="#ep-"]') : null;
    if (!a || !baseWrap || !baseWrap.hidden) return;
    var tgt = document.getElementById(a.getAttribute('href').slice(1));
    if (tgt && baseWrap.contains(tgt)) {
      baseWrap.hidden = false;
      if (baseChk) baseChk.checked = true;
    }
  });

  var rawChk = document.getElementById('pdf-chk-raw');
  if (rawChk) {
    rawChk.addEventListener('change', function(){ document.body.classList.toggle('hide-raw', !rawChk.checked); });
  }
  var maskChk = document.getElementById('pdf-chk-mask');
  if (maskChk) {
    var orig = [];
    document.querySelectorAll('.cred-secret').forEach(function(el){ orig.push([el, el.textContent]); });
    maskChk.addEventListener('change', function(){
      orig.forEach(function(pair){
        pair[0].textContent = maskChk.checked ? ('[REDACTED — ' + (pair[0].getAttribute('data-ref') || 'secret') + ']') : pair[1];
      });
    });
  }
  // Reproduce the exact Workspace graph arrangement (using saved voyager-ws-pos-v3-<slug> coordinates!)
  // in razor-sharp Vector SVG (Light or Dark theme), plus optional toggle to exact Live Canvas PNG screenshot
  var shotBtn = document.getElementById('pdf-toggle-shot');
  var liveBox = document.getElementById('pdf-live-shot');
  var liveImg = document.getElementById('pdf-live-img');
  var vecBox = document.getElementById('pdf-vec-graph');
  var gData = null;
  try { gData = JSON.parse(document.getElementById('pdf-graph-data').textContent || 'null'); } catch (e) {}

  function compactComponentsJS(nodes, edges, pos) {
    if (!nodes || nodes.length <= 1) return pos;
    var adj = {};
    nodes.forEach(function(n){ adj[n.id] = {}; });
    (edges || []).forEach(function(e){
      if (adj[e.from] && adj[e.to]) { adj[e.from][e.to] = 1; adj[e.to][e.from] = 1; }
    });
    var seen = {}, comps = [];
    nodes.forEach(function(n){
      if (seen[n.id] || !pos[n.id]) return;
      var comp = [], q = [n.id];
      seen[n.id] = 1;
      while (q.length) {
        var u = q.shift();
        comp.push(u);
        Object.keys(adj[u] || {}).forEach(function(v){
          if (!seen[v] && pos[v]) { seen[v] = 1; q.push(v); }
        });
      }
      comps.push(comp);
    });
    if (comps.length <= 1) return pos;
    comps.sort(function(a, b){ return b.length - a.length; });
    var bbox = function(c) {
      var x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      c.forEach(function(id){
        var p = pos[id];
        if (p.x < x0) x0 = p.x; if (p.x > x1) x1 = p.x;
        if (p.y < y0) y0 = p.y; if (p.y > y1) y1 = p.y;
      });
      return { x0: x0, y0: y0, x1: x1, y1: y1, w: Math.max(80, x1 - x0), h: Math.max(70, y1 - y0) };
    };
    var mb = bbox(comps[0]);
    var gap = 64;
    var dockRight = mb.w <= mb.h * 1.65;
    var curX = dockRight ? (mb.x1 + gap + 55) : mb.x0;
    var curY = dockRight ? mb.y0 : (mb.y1 + gap + 50);
    var colW = 0, rowH = 0;
    for (var i = 1; i < comps.length; i++) {
      var cb = bbox(comps[i]);
      if (dockRight) {
        if (curY > mb.y0 && (curY + cb.h) > (mb.y1 + 60)) {
          curX += colW + gap + 55; curY = mb.y0; colW = 0;
        }
        var dx = curX - cb.x0, dy = curY - cb.y0;
        comps[i].forEach(function(id){ pos[id] = { x: pos[id].x + dx, y: pos[id].y + dy }; });
        curY += cb.h + gap + 50;
        colW = Math.max(colW, cb.w);
      } else {
        if (curX > mb.x0 && (curX + cb.w) > (mb.x1 + 60)) {
          curX = mb.x0; curY += rowH + gap + 50; rowH = 0;
        }
        var dx2 = curX - cb.x0, dy2 = curY - cb.y0;
        comps[i].forEach(function(id){ pos[id] = { x: pos[id].x + dx2, y: pos[id].y + dy2 }; });
        curX += cb.w + gap + 55;
        rowH = Math.max(rowH, cb.h);
      }
    }
    return pos;
  }

  function convexHullJS(pts) {
    var sorted = pts.slice().sort(function(a, b){ return (a.x - b.x) || (a.y - b.y); });
    if (sorted.length <= 2) return sorted;
    var cross = function(o, a, b){ return (a.x - o.x) * (b.y - o.y) - (a.y - o.y) * (b.x - o.x); };
    var lo = [], hi = [];
    for (var i = 0; i < sorted.length; i++) {
      while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], sorted[i]) <= 0) lo.pop();
      lo.push(sorted[i]);
    }
    for (var j = sorted.length - 1; j >= 0; j--) {
      while (hi.length >= 2 && cross(hi[hi.length - 2], hi[hi.length - 1], sorted[j]) <= 0) hi.pop();
      hi.push(sorted[j]);
    }
    lo.pop(); hi.pop();
    return lo.concat(hi);
  }

  function sourceAreaPathJS(pts, pad) {
    if (!pts.length) return null;
    if (pts.length === 1) {
      var p = pts[0];
      return {
        d: 'M ' + (p.x - pad).toFixed(1) + ' ' + p.y.toFixed(1) + ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 1 0 ' + (p.x + pad).toFixed(1) + ' ' + p.y.toFixed(1) + ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 1 0 ' + (p.x - pad).toFixed(1) + ' ' + p.y.toFixed(1) + ' Z',
        lx: p.x - pad + 6, ly: p.y - pad - 6,
      };
    }
    if (pts.length === 2) {
      var p1 = pts[0], p2 = pts[1], dx = p2.x - p1.x, dy = p2.y - p1.y, dist = Math.hypot(dx, dy);
      if (dist < 1) return sourceAreaPathJS([p1], pad);
      var nx = -dy / dist * pad, ny = dx / dist * pad;
      return {
        d: 'M ' + (p1.x + nx).toFixed(1) + ' ' + (p1.y + ny).toFixed(1) + ' L ' + (p2.x + nx).toFixed(1) + ' ' + (p2.y + ny).toFixed(1) +
           ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 0 1 ' + (p2.x - nx).toFixed(1) + ' ' + (p2.y - ny).toFixed(1) +
           ' L ' + (p1.x - nx).toFixed(1) + ' ' + (p1.y - ny).toFixed(1) +
           ' A ' + pad.toFixed(1) + ' ' + pad.toFixed(1) + ' 0 0 1 ' + (p1.x + nx).toFixed(1) + ' ' + (p1.y + ny).toFixed(1) + ' Z',
        lx: Math.min(p1.x, p2.x) - pad * 0.55, ly: Math.min(p1.y, p2.y) - pad - 6,
      };
    }
    var hull = convexHullJS(pts);
    if (hull.length < 3) return sourceAreaPathJS(hull, pad);
    var cx = 0, cy = 0;
    hull.forEach(function(p){ cx += p.x; cy += p.y; });
    cx /= hull.length; cy /= hull.length;
    var exp = hull.map(function(p){
      var ddx = p.x - cx, ddy = p.y - cy, dl = Math.max(1, Math.hypot(ddx, ddy));
      return { x: p.x + (ddx / dl) * pad, y: p.y + (ddy / dl) * pad };
    });
    var n = exp.length, mids = [];
    for (var i = 0; i < n; i++) {
      var nxP = exp[(i + 1) % n];
      mids.push({ x: (exp[i].x + nxP.x) / 2, y: (exp[i].y + nxP.y) / 2 });
    }
    var segs = ['M ' + mids[n - 1].x.toFixed(1) + ' ' + mids[n - 1].y.toFixed(1)];
    var minX = Infinity, minY = Infinity;
    for (var j = 0; j < n; j++) {
      segs.push('Q ' + exp[j].x.toFixed(1) + ' ' + exp[j].y.toFixed(1) + ' ' + mids[j].x.toFixed(1) + ' ' + mids[j].y.toFixed(1));
      if (exp[j].x < minX) minX = exp[j].x;
      if (exp[j].y < minY) minY = exp[j].y;
    }
    segs.push('Z');
    return { d: segs.join(' '), lx: minX + 12, ly: minY - 4 };
  }

  function renderSyncedVectorGraph(dark) {
    if (!vecBox || !gData || !gData.nodes || !gData.nodes.length) return;
    var saved = null;
    if (meta.slug) {
      try {
        var rawPos = localStorage.getItem('voyager-ws-pos-v3-' + meta.slug);
        if (rawPos) saved = JSON.parse(rawPos);
      } catch (e) {}
    }
    var matched = 0;
    var pos = {};
    if (saved) {
      gData.nodes.forEach(function(n){
        var p = saved[n.id];
        if (p && typeof p.x === 'number' && typeof p.y === 'number') {
          pos[n.id] = { x: p.x, y: p.y };
          matched++;
        }
      });
    }
    var useSaved = matched >= Math.max(1, Math.floor(gData.nodes.length * 0.5));
    if (!useSaved) {
      pos = {};
      gData.nodes.forEach(function(n){ pos[n.id] = { x: Number(n.x || 0), y: Number(n.y || 0) }; });
    } else {
      var cx0 = 0, cy0 = 0, cnt0 = 0;
      Object.keys(pos).forEach(function(k){ cx0 += pos[k].x; cy0 += pos[k].y; cnt0++; });
      cx0 = cnt0 ? cx0 / cnt0 : 0; cy0 = cnt0 ? cy0 / cnt0 : 0;
      var miss = 0;
      gData.nodes.forEach(function(n){
        if (!pos[n.id]) {
          var ang = miss * 1.1;
          pos[n.id] = { x: cx0 + 120 * Math.cos(ang), y: cy0 + 120 * Math.sin(ang) };
          miss++;
        }
      });
    }
    // Always dock stray disconnected islands tightly beside the main cluster (eliminates 70% empty-margin whitespace)
    pos = compactComponentsJS(gData.nodes, gData.edges || [], pos);
    var minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    gData.nodes.forEach(function(n){
      var p = pos[n.id];
      if (p.x < minX) minX = p.x; if (p.x > maxX) maxX = p.x;
      if (p.y < minY) minY = p.y; if (p.y > maxY) maxY = p.y;
    });
    var padX = 95, padY = 68;
    var vx0 = minX - padX, vy0 = minY - padY;
    var vw = Math.max(540, (maxX - minX) + padX * 2), vh = Math.max(280, (maxY - minY) + padY * 2);
    var sc = Math.max(1, Math.min(1.65, vw / 920));
    var NS = 'http://www.w3.org/2000/svg';
    var mk = function(tag, attrs, txt) {
      var el = document.createElementNS(NS, tag);
      if (attrs) Object.keys(attrs).forEach(function(k){ el.setAttribute(k, String(attrs[k])); });
      if (txt !== undefined && txt !== null) el.textContent = String(txt);
      return el;
    };
    var bg = dark ? '#0b0e17' : '#f8fafc';
    var brd = dark ? '#1e293b' : '#cbd5e1';
    var txtCol = dark ? '#e2e8f0' : '#0f172a';
    var pillBg = dark ? '#111524' : '#ffffff';
    var sevCol = { high: '#dc2626', medium: '#d97706', hard: '#8b5cf6', low: dark ? '#64748b' : '#94a3b8' };
    var nodeCol = { key: '#0284c7', account: '#db2777', host: '#0f766e', ip: '#2563eb', domain: '#4f46e5', url: '#7c3aed', cred: '#9333ea', source: '#475569', other: '#64748b' };
    var srcPal = ['#0284c7', '#7c3aed', '#059669', '#d97706', '#db2777', '#4f46e5', '#0891b2', '#ea580c'];
    var srcColor = function(s) {
      var h = 0;
      for (var i = 0; i < s.length; i++) h = ((h * 33) + s.charCodeAt(i)) >>> 0;
      return srcPal[h % srcPal.length];
    };
    var svg = mk('svg', { 'class': 'pdf-svg', viewBox: vx0.toFixed(1) + ' ' + vy0.toFixed(1) + ' ' + vw.toFixed(1) + ' ' + vh.toFixed(1), role: 'img' });
    var defs = mk('defs');
    Object.keys(sevCol).forEach(function(k){
      var m = mk('marker', { id: 'sarr-' + k, viewBox: '0 0 10 10', refX: 10, refY: 5, markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse' });
      m.appendChild(mk('path', { d: 'M 0 1 L 10 5 L 0 9 z', fill: sevCol[k] }));
      defs.appendChild(m);
    });
    svg.appendChild(defs);
    svg.appendChild(mk('rect', { x: vx0.toFixed(1), y: vy0.toFixed(1), width: vw.toFixed(1), height: vh.toFixed(1), rx: 10, fill: bg, stroke: brd }));

    // 1. Log Source Areas (shaded convex-hull zones + crisp source label pills)
    var bySrc = {};
    gData.nodes.forEach(function(n){
      var s = (n.src || '').trim();
      if (!s || !pos[n.id]) return;
      if (!bySrc[s]) bySrc[s] = [];
      bySrc[s].push(n);
    });
    var clusters = [], covered = {};
    Object.keys(bySrc).sort(function(a, b){ return bySrc[b].length - bySrc[a].length || a.localeCompare(b); }).forEach(function(src){
      var rem = bySrc[src].slice();
      while (rem.length) {
        var cl = [rem.shift()], chg = true;
        while (chg) {
          chg = false;
          var still = [];
          rem.forEach(function(cand){
            var pc = pos[cand.id];
            var near = cl.some(function(m){ return Math.hypot(pc.x - pos[m.id].x, pc.y - pos[m.id].y) <= 340 * sc; });
            if (near) { cl.push(cand); chg = true; } else still.push(cand);
          });
          rem = still;
        }
        if (cl.length >= 2) { clusters.push({ src: src, nodes: cl }); covered[src] = 1; }
      }
      if (!covered[src] && bySrc[src].length === 1) clusters.push({ src: src, nodes: bySrc[src] });
    });
    clusters.forEach(function(cl){
      var pts = cl.nodes.map(function(n){ return pos[n.id]; });
      var area = sourceAreaPathJS(pts, 36 * sc);
      if (!area) return;
      var col = srcColor(cl.src);
      var gA = mk('g', { 'class': 'pdf-src-area', 'data-source': cl.src });
      gA.appendChild(mk('path', {
        d: area.d, fill: col, 'fill-opacity': dark ? 0.14 : 0.08,
        stroke: col, 'stroke-opacity': dark ? 0.55 : 0.52,
        'stroke-width': (1.3 * sc).toFixed(2),
        'stroke-dasharray': (6 * sc).toFixed(1) + ',' + (4 * sc).toFixed(1),
      }));
      var sLbl = cl.src.length > 34 ? cl.src.slice(0, 33) + '…' : cl.src;
      var fs = 8.6 * sc;
      var pw = Math.max(56 * sc, sLbl.length * (fs * 0.56) + 12 * sc);
      var ph = 15 * sc;
      var px = Math.max(vx0 + 8, Math.min(vx0 + vw - pw - 8, area.lx));
      var py = Math.max(vy0 + 8, area.ly - ph * 0.5);
      gA.appendChild(mk('rect', { x: px.toFixed(1), y: py.toFixed(1), width: pw.toFixed(1), height: ph.toFixed(1), rx: (4 * sc).toFixed(1), fill: pillBg, 'fill-opacity': 0.94, stroke: col, 'stroke-width': (0.9 * sc).toFixed(2) }));
      gA.appendChild(mk('text', { x: (px + 6 * sc).toFixed(1), y: (py + ph * 0.72).toFixed(1), 'font-size': fs.toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: col }, sLbl));
      svg.appendChild(gA);
    });

    // 2. Semantic Edges
    var pairCnt = {}, pairSeen = {};
    (gData.edges || []).forEach(function(e){
      var pk = e.from < e.to ? (e.from + '|' + e.to) : (e.to + '|' + e.from);
      pairCnt[pk] = (pairCnt[pk] || 0) + 1;
    });
    (gData.edges || []).forEach(function(e){
      var p1 = pos[e.from], p2 = pos[e.to];
      if (!p1 || !p2) return;
      var dx = p2.x - p1.x, dy = p2.y - p1.y, d = Math.max(1, Math.hypot(dx, dy));
      var pad = 18 * sc, sx = p1.x + (dx / d) * pad, sy = p1.y + (dy / d) * pad, tx = p2.x - (dx / d) * pad, ty = p2.y - (dy / d) * pad;
      var pk = e.from < e.to ? (e.from + '|' + e.to) : (e.to + '|' + e.from);
      var idxP = pairSeen[pk] || 0; pairSeen[pk] = idxP + 1;
      var totP = pairCnt[pk] || 1;
      var off = totP > 1 ? (idxP - (totP - 1) / 2) * 28 * sc : 0;
      var cx = (sx + tx) / 2 + (-dy / d) * off, cy = (sy + ty) / 2 + (dx / d) * off;
      var sev = e.sev || 'low', col = sevCol[sev] || sevCol.low;
      var attrs = { d: 'M ' + sx.toFixed(1) + ' ' + sy.toFixed(1) + ' Q ' + cx.toFixed(1) + ' ' + cy.toFixed(1) + ' ' + tx.toFixed(1) + ' ' + ty.toFixed(1),
                    fill: 'none', stroke: col, 'stroke-width': (((sev === 'high' || sev === 'hard') ? 2.5 : (sev === 'medium' ? 1.8 : 1.2)) * sc).toFixed(2),
                    opacity: 0.9, 'marker-end': 'url(#sarr-' + sev + ')' };
      if (sev === 'low') attrs['stroke-dasharray'] = (5 * sc).toFixed(1) + ',' + (3 * sc).toFixed(1);
      svg.appendChild(mk('path', attrs));
      if (e.label && (sev === 'high' || sev === 'hard' || sev === 'medium')) {
        var lx = (sx + 2 * cx + tx) / 4, ly = (sy + 2 * cy + ty) / 4;
        var lbl = e.label.length > 28 ? e.label.slice(0, 27) + '…' : e.label;
        var fsE = 8.5 * sc, tw = Math.min(165 * sc, Math.max(44 * sc, lbl.length * (fsE * 0.6) + 10 * sc)), eh = 15 * sc;
        svg.appendChild(mk('rect', { x: (lx - tw / 2).toFixed(1), y: (ly - eh / 2).toFixed(1), width: tw.toFixed(1), height: eh.toFixed(1), rx: (3 * sc).toFixed(1), fill: pillBg, stroke: col, 'stroke-width': (0.8 * sc).toFixed(2), opacity: 0.95 }));
        svg.appendChild(mk('text', { x: lx.toFixed(1), y: (ly + fsE * 0.32).toFixed(1), 'text-anchor': 'middle', 'font-size': fsE.toFixed(1), 'font-weight': 600, fill: col }, lbl));
      }
    });

    // 3. Entity Nodes
    var glyphs = { account: 'U', host: 'H', ip: 'IP', domain: 'D', cred: '🔑', key: '★', source: 'S' };
    gData.nodes.forEach(function(n){
      var p = pos[n.id], fill = nodeCol[n.typ] || '#475569', r = (n.is_key ? 15 : 11) * sc;
      var ring = (n.sev === 'high' || n.sev === 'medium') ? sevCol[n.sev] : (dark ? '#0b0e17' : '#ffffff');
      if (n.is_key) svg.appendChild(mk('circle', { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: (r + 4 * sc).toFixed(1), fill: 'none', stroke: fill, 'stroke-width': (1.2 * sc).toFixed(2), opacity: 0.5 }));
      svg.appendChild(mk('circle', { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: r.toFixed(1), fill: fill, stroke: ring, 'stroke-width': ((n.is_key ? 2.5 : 1.8) * sc).toFixed(2) }));
      svg.appendChild(mk('text', { x: p.x.toFixed(1), y: (p.y + 3.4 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (9 * sc).toFixed(1), 'font-weight': 700, fill: '#ffffff' }, glyphs[n.typ] || 'E'));
      var lbl = n.label.length > 30 ? n.label.slice(0, 29) + '…' : n.label;
      svg.appendChild(mk('text', { x: p.x.toFixed(1), y: (p.y + r + 13.5 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (10 * sc).toFixed(1), 'font-weight': n.is_key ? 700 : 600, fill: txtCol }, lbl));
    });

    // 4. Time-Consistent Compromise Chain Overlay (Main Anchor -> Reached Compromised Targets)
    var chains = gData.chains || {};
    var anchor = chains.anchor || null;
    var reached = (chains.paths || []).filter(function(cp){ return (cp.status === 'confirmed' || cp.status === 'plausible') && cp.hops && cp.hops.length; });
    if (anchor && reached.length) {
      var posByLow = {};
      gData.nodes.forEach(function(n){ if (pos[n.id]) posByLow[String(n.label || '').toLowerCase()] = pos[n.id]; });
      var cpos = function(nid, lbl){ return pos[nid] || posByLow[String(lbl || '').toLowerCase()] || null; };
      var gC = mk('g', { 'class': 'pdf-chain-overlay' });
      var ap = cpos(anchor.id, anchor.label);
      if (ap) {
        var ar = 22 * sc, aw = 76 * sc, ah = 13.5 * sc;
        gC.appendChild(mk('circle', { cx: ap.x.toFixed(1), cy: ap.y.toFixed(1), r: ar.toFixed(1), fill: 'none', stroke: '#e11d48', 'stroke-width': (2 * sc).toFixed(2), 'stroke-dasharray': (4 * sc).toFixed(1) + ',' + (3 * sc).toFixed(1) }));
        gC.appendChild(mk('rect', { x: (ap.x - aw / 2).toFixed(1), y: (ap.y - ar - ah - 3 * sc).toFixed(1), width: aw.toFixed(1), height: ah.toFixed(1), rx: (3.5 * sc).toFixed(1), fill: '#881337', stroke: '#fb7185', 'stroke-width': (0.8 * sc).toFixed(2) }));
        gC.appendChild(mk('text', { x: ap.x.toFixed(1), y: (ap.y - ar - ah * 0.28 - 3 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (7.8 * sc).toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: '#ffe4e6' }, '★ MAIN ANCHOR'));
      }
      var seenH = {};
      reached.slice(0, 8).forEach(function(cp){
        var isHi = (cp.status === 'confirmed' || cp.likelihood === 'high'), col = isHi ? '#e11d48' : '#d97706';
        cp.hops.forEach(function(h, idx){
          var u = cpos(h.from_id, h.from), v = cpos(h.to_id, h.to);
          if (!u || !v) return;
          var hk = u.x.toFixed(1) + ',' + u.y.toFixed(1) + '->' + v.x.toFixed(1) + ',' + v.y.toFixed(1);
          if (seenH[hk]) return; seenH[hk] = 1;
          var dx = v.x - u.x, dy = v.y - u.y, dist = Math.max(1, Math.hypot(dx, dy));
          var pad = 19 * sc, sx = u.x + (dx / dist) * pad, sy = u.y + (dy / dist) * pad, tx = v.x - (dx / dist) * pad, ty = v.y - (dy / dist) * pad;
          var off = 22 * sc, cx = (sx + tx) / 2 + (-dy / dist) * off, cy = (sy + ty) / 2 + (dx / dist) * off;
          gC.appendChild(mk('path', { d: 'M ' + sx.toFixed(1) + ' ' + sy.toFixed(1) + ' Q ' + cx.toFixed(1) + ' ' + cy.toFixed(1) + ' ' + tx.toFixed(1) + ' ' + ty.toFixed(1), fill: 'none', stroke: col, 'stroke-width': (2.6 * sc).toFixed(2), 'stroke-dasharray': (7 * sc).toFixed(1) + ',' + (4 * sc).toFixed(1), opacity: 0.92, 'marker-end': 'url(#sarr-' + (isHi ? 'high' : 'medium') + ')' }));
          var mx = (sx + 2 * cx + tx) / 4, my = (sy + 2 * cy + ty) / 4;
          gC.appendChild(mk('circle', { cx: mx.toFixed(1), cy: my.toFixed(1), r: (7.2 * sc).toFixed(1), fill: col, stroke: dark ? '#0b0e17' : '#ffffff', 'stroke-width': (1.2 * sc).toFixed(2) }));
          gC.appendChild(mk('text', { x: mx.toFixed(1), y: (my + 2.8 * sc).toFixed(1), 'text-anchor': 'middle', 'font-size': (8.2 * sc).toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: '#ffffff' }, String(idx + 1)));
        });
        var tp = cpos(cp.target_id, cp.target);
        if (tp) {
          var pill = '⛓ ' + (cp.hop_count || cp.hops.length) + 'h · ' + (cp.status_text || 'linked');
          var pw = Math.max(48 * sc, pill.length * 5 * sc + 10 * sc), ph = 13.5 * sc;
          gC.appendChild(mk('rect', { x: (tp.x - pw / 2).toFixed(1), y: (tp.y - 22 * sc - ph).toFixed(1), width: pw.toFixed(1), height: ph.toFixed(1), rx: (3.5 * sc).toFixed(1), fill: isHi ? '#9f1239' : '#92400e', stroke: col, 'stroke-width': (0.9 * sc).toFixed(2) }));
          gC.appendChild(mk('text', { x: tp.x.toFixed(1), y: (tp.y - 22 * sc - ph * 0.28).toFixed(1), 'text-anchor': 'middle', 'font-size': (7.8 * sc).toFixed(1), 'font-family': 'ui-monospace,monospace', 'font-weight': 700, fill: '#ffffff' }, pill));
        }
      });
      svg.appendChild(gC);
    }

    while (vecBox.firstChild) vecBox.removeChild(vecBox.firstChild);
    vecBox.appendChild(svg);
  }

  // Default to synced Vector SVG matching exact Workspace layout (Light theme for crisp white-paper PDFs)
  renderSyncedVectorGraph(false);

  var hasLiveShot = false;
  if (meta.slug && liveBox && liveImg && vecBox) {
    try {
      var key = 'voyager-pdf-snap-' + meta.slug;
      var raw = localStorage.getItem(key);
      if (raw) {
        var obj = JSON.parse(raw);
        if (obj && obj.img && obj.img.indexOf('data:image/png;base64,') === 0 && (Date.now() - (obj.at || 0)) < 300000) {
          liveImg.src = obj.img;
          hasLiveShot = true;
        }
      }
    } catch (e) {}
  }
  if (shotBtn && vecBox) {
    var modes = hasLiveShot ? ['vec-light', 'vec-dark', 'live'] : ['vec-light', 'vec-dark'];
    var modeIdx = 0;
    var modeLbl = { 'vec-light': 'Graph: Vector Light', 'vec-dark': 'Graph: Vector Dark', 'live': 'Graph: Live Canvas PNG' };
    shotBtn.hidden = false;
    shotBtn.textContent = modeLbl[modes[0]];
    shotBtn.addEventListener('click', function(){
      modeIdx = (modeIdx + 1) % modes.length;
      var m = modes[modeIdx];
      shotBtn.textContent = modeLbl[m];
      if (m === 'live' && liveBox) {
        liveBox.hidden = false; vecBox.hidden = true;
      } else {
        if (liveBox) liveBox.hidden = true;
        vecBox.hidden = false;
        renderSyncedVectorGraph(m === 'vec-dark');
      }
    });
  }
})();"""


def _sec_claims(snap, scrub):
    """E(h): every claim and what bears on it, the rows the workbook's Claims sheet holds (claims.xref)."""
    from voyager.analyzers.incident import claims as cl
    rows = list(cl.xref(snap.get("claims"), snap.get("witnesses"), snap.get("gaps")))
    if not rows:
        return "", 0
    cols = ["claim", "status", "claim text", "relation", "ref", "source", "time (UTC)", "proof or state", "why"]
    at = [cl.XREF_COLS.index(c) for c in cols]
    out = ['<section class="pdf-sec pdf-break" id="sec-claims"><h2>Claims and their evidence</h2>',
           '<table class="pdf-tbl"><thead><tr>' + "".join(f"<th>{_e(c)}</th>" for c in cols) + "</tr></thead><tbody>"]
    for r in rows:
        out.append("<tr>" + "".join(f"<td>{_e(scrub(str(r[i])))}</td>" for i in at) + "</tr>")
    out.append("</tbody></table></section>")
    return "".join(out), len({r[0] for r in rows})


def render_pdf_report(title, snap, creds=None, marked=None, slug="", report_version=None, positions=None, options=None):
    """Build the complete Workspace-powered printable PDF report HTML with Cover, Index,
    per-section page breaks, hyperlinked uncollapsed E## references, and full command/raw detail."""
    if report_version is None:
        from voyager.analyzers import incident as _inc
        report_version = _inc.REPORT_VERSION
    marked_list = list(marked or [])
    marked_set = set(marked_list)
    scrub = _make_scrubber(creds, snap=snap)
    opts = options or {}
    show_raw = bool(opts.get("show_raw", True))
    mask_creds = bool(opts.get("mask_creds", False))
    include_base = bool(opts.get("include_base", False))

    bar = (
        '<div class="ws-print-bar">'
        f'<span><strong>SplunkVoyager Executive &amp; Technical Report</strong> · {_e(title)}</span>'
        '<div class="ws-print-ctrls">'
        '<button type="button" id="pdf-toggle-shot" class="sec" hidden>Graph: Vector SVG</button>'
        f'<label><input type="checkbox" id="pdf-chk-raw"{" checked" if show_raw else ""}> Raw excerpts</label>'
        f'<label><input type="checkbox" id="pdf-chk-mask"{" checked" if mask_creds else ""}> Redact clear creds</label>'
        f'<label><input type="checkbox" id="pdf-chk-base"{" checked" if include_base else ""}> Include baseline</label>'
        '<button type="button" id="ws-download-pdf">Download .PDF</button>'
        '<button type="button" id="ws-do-print" class="sec">Browser Print</button>'
        '</div></div>'
    )

    graph_data = _build_pdf_graph_data(snap, scrub, positions=positions)
    shown_answers = _filter_exec_answers(snap.get("answers") or [], creds=creds)
    sec_exec = _sec_executive(snap, scrub, creds=creds)
    sec_forest, n_spikes = _sec_forest_to_trees(snap, marked_set, scrub, graph_data)
    sec_chain, n_sig, n_base = _sec_attack_chain(snap, marked_set, scrub, include_base=include_base)
    sec_creds, (n_pw, n_tok, n_oth) = _sec_credentials(creds, snap=snap, mask_creds=mask_creds)
    sec_logons, n_accts = _sec_logons_and_activity(snap)
    sec_events, n_events = _sec_key_events(snap, marked_set)
    sec_http, n_http = _sec_http_network(snap)
    sec_ps, n_ps = _sec_windows_powershell(snap, scrub)
    sec_kerb, n_kerb = _sec_kerberos_auth(snap, scrub)
    sec_scope, n_inds = _sec_indicators_and_scope(snap)
    sec_claims, n_claims = _sec_claims(snap, scrub)

    # the owner (2026-12-15): a section with nothing relevant in it is pointless; the checks say what was looked at
    counts = {"episodes": n_sig, "spikes": _n_changes(snap, marked_set), "creds": len(list(creds or [])),
              "logons": _relevant_logons(snap), "events": n_events, "http": n_http, "windows": n_ps,
              "kerberos": len((snap.get("kerberos_analysis") or {}).get("findings") or []), "indicators": n_inds}
    check_rows = checks(snap, counts)
    if not _exec_relevant(snap, check_rows):
        sec_exec = ""
    chains = graph_data.get("chains") or {}
    reached = [p for p in (chains.get("paths") or []) if p.get("status") in ("confirmed", "plausible")]
    if not (n_sig or n_spikes or (chains.get("anchor") and reached)):
        sec_forest = ""
    if not counts["logons"]:
        sec_logons = ""
    if not counts["kerberos"]:
        sec_kerb = ""
    if not n_events:
        sec_events = ""
    if not n_http:
        sec_http = ""
    if not n_ps:
        sec_ps = ""
    findings_shown = any(x for x in (sec_exec, sec_forest, sec_chain, sec_creds, sec_logons, sec_events, sec_http,
                                     sec_ps, sec_kerb))
    if not (n_inds or findings_shown):
        sec_scope = ""

    toc = []
    if sec_exec:
        toc.append((str(len(toc) + 1), "sec-exec", "Executive Summary",
                    "Attack Chain executive cards (How it started, Commands, Logons, IDS) & priority response actions.",
                    f"{len(shown_answers)} summary cards"))
    if sec_forest:
        toc.append((str(len(toc) + 1), "sec-forest", "Forest to Trees: Topology, Timeline & Activity Spikes",
                    "Entity & attack relationship diagram, multi-lane activity timeline, and focused spike mini-charts.",
                    f"{n_spikes} spike(s) / peaks"))
    if sec_chain:
        toc.append((str(len(toc) + 1), "sec-chain", "Attack Chain & Signal Episodes",
                    "Chronological investigation storyline with linked detections, hosts, and baseline annotations.",
                    f"{n_sig} signal" + (f" · {n_base} baseline" if n_base else "")))
    if sec_creds:
        toc.append((str(len(toc) + 1), "sec-creds", "Credentials found",
                    "Exposed secrets prioritized by type: clear-text passwords first, then API keys/tokens/JWTs, then hashes.",
                    f"{n_pw} password(s) · {n_tok} token(s)"))
    if sec_logons:
        toc.append((str(len(toc) + 1), "sec-logons", "Suspicious Logon & Compromised Account Activity",
                    "Consolidated per-account logon targets, cross-log actions checked, client programs, and hourly rates.",
                    f"{n_accts} account(s)"))
    if sec_events:
        toc.append((str(len(toc) + 1), "sec-events", "Key Interpreted Events",
                    "Chronological human-readable events with full executed commands (arguments intact) and raw records.",
                    f"{n_events:,} event(s)"))
    if sec_http:
        toc.append((str(len(toc) + 1), "sec-http", "HTTP & Network Payload Analysis",
                    "Attack-stage classification and matched web/network payloads across targeted sites.",
                    f"{n_http} match(es)"))
    if sec_ps:
        toc.append((str(len(toc) + 1), "sec-powershell", "PowerShell & Windows Execution Analysis",
                    "Deduplicated PowerShell payloads with Base64/obfuscation decoding, intent classification, and LogonId chains.",
                    f"{n_ps} item(s)"))
    if sec_kerb:
        toc.append((str(len(toc) + 1), "sec-kerberos", "Kerberos & Windows Authentication Analysis",
                    "TGT/TGS ticket profile, RC4/AES encryption, SPNs accessed, 4648 explicit credential destinations, decoded 4771 failures, and protocol/logon-type breakdown.",
                    f"{n_kerb} item(s)"))
    if sec_claims:
        toc.append((str(len(toc) + 1), "sec-claims", "Claims and their evidence",
                    "Each claim with the observations that support or oppose it and what would settle it.",
                    f"{n_claims} claim(s)"))
    if sec_scope:
        toc.append((str(len(toc) + 1), "sec-scope", "Signal Indicators & Investigation Scope",
                    "Extracted signal indicators, log sources read/unpulled, and detection criteria.",
                    f"{n_inds} indicator group(s)"))

    sec_index = _sec_index(toc) if toc else ""
    present = {a for _, a, _, _, _ in toc}
    sec_cover = _sec_cover(title, snap, marked_list, scrub, checks_html=_sec_checks(check_rows, present),
                           report_version=report_version)

    sections = [
        sec_cover,
        sec_index,
        sec_exec,
        sec_forest,
        sec_chain,
        sec_creds,
        sec_logons,
        sec_events,
        sec_http,
        sec_ps,
        sec_kerb,
        sec_claims,
        sec_scope,
    ]

    meta_json = json_for_script({"slug": slug, "title": str(title)})
    marks_json = json_for_script(marked_list)
    graph_json = json_for_script(graph_data)
    body_cls = "" if show_raw else ' class="hide-raw"'
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="color-scheme" content="light"><meta name="darkreader-lock">',
        f'<meta name="voyager-report" content="{int(report_version)}">',
        f"<title>{_e(title)} · Executive PDF Report</title>",
        f"<style>{PDF_CSS}</style>",
        f"</head><body{body_cls}>",
        bar,
        '<main class="pdf-page">',
        _unlink_missing("\n".join(s for s in sections if s)),
        "</main>",
        f'<script type="application/json" id="pdf-meta">{meta_json}</script>',
        f'<script type="application/json" id="pdf-graph-data">{graph_json}</script>',
        f'<script type="application/json" id="ws-marks">{marks_json}</script>',
        f"<script>{PDF_JS}</script>",
        "</body></html>",
    ]) + "\n"
