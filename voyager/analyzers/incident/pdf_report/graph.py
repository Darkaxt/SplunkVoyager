"""The entity relationship map: graph data built like workspace/graph.js:buildGraph() and its vector SVG."""
import math

from voyager.analyzers.incident.pdf_report.fmt import _SEV_COL, _e, _trunc
from voyager.analyzers.incident.pdf_report.graph_layout import (
    _compact_components_py, _group_source_clusters, _layout_force_py, _source_area_path)
from voyager.analyzers.incident.workspace import _K_IN_LABEL_RE, _is_k_placeholder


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


# Legibility limits of the printed map (docs/components/pdf.md): members are chosen by criteria and the map
# says how many it left out; the workspace graph has them all
_MAP_NODES = 48
_MAP_EDGES = 80
_OVERLAY_PATHS = 8
_EDGE_RANK = {"hard": 0, "high": 1, "medium": 2, "low": 3}


def _reached_paths(chains):
    """The chain paths worth drawing, strongest first: confirmed, then high likelihood, then fewest hops."""
    reached = [p for p in (chains.get("paths") or []) if p.get("status") in ("confirmed", "plausible") and (p.get("hops") or [])]
    return sorted(reached, key=lambda p: (p.get("status") != "confirmed", p.get("likelihood") != "high",
                                          int(p.get("hop_count") or len(p.get("hops") or ()))))


def _resolve_end(nid, label, typ, nodes, ids_by_low):
    """The one map node a chain endpoint is: its own id, or else (older chains) the only map node with that name
    and a compatible type. A name never stands for an entity of another type (audit A2, #32); None when unsure."""
    if nid and nid in nodes:
        return nid
    sid = str(nid or "")
    want = str(typ or "").lower()
    if not want and sid.startswith("ent:") and sid.count(":") >= 2:
        want = sid.split(":")[1]
    elif not want and sid.startswith("src:"):
        want = "source"
    cands = [x for x in ids_by_low.get(str(label or "").strip().lower(), ())
             if (nodes[x]["typ"] == want if want else (nodes[x]["is_key"] or not sid.startswith("key:")))]
    return cands[0] if len(cands) == 1 else None


def _resolve_path(path, nodes, ids_by_low):
    """([(from node, to node) per hop], target node) on the map, or None when any end does not resolve."""
    hops = []
    for h in path.get("hops") or ():
        f = _resolve_end(h.get("from_id"), h.get("from"), h.get("from_typ"), nodes, ids_by_low)
        t = _resolve_end(h.get("to_id"), h.get("to"), h.get("to_typ"), nodes, ids_by_low)
        if f is None or t is None:
            return None
        hops.append([f, t])
    tgt = None
    if path.get("target_id") or path.get("target"):
        tgt = _resolve_end(path.get("target_id"), path.get("target"), path.get("target_typ"), nodes, ids_by_low)
        if tgt is None:
            return None
    return hops, tgt


def _build_pdf_graph_data(snap, scrub, positions=None):
    """Build the exact same graph nodes & edges as `workspace/graph.js:buildGraph()` (with identical node IDs so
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

    # 2. Relevant semantic relations (exact same priority as workspace/graph.js)
    rels = [r for r in (snap.get("relations") or []) if r.get("relevant") or r.get("hard") or r.get("sev") in ("high", "medium")]
    if not rels:
        rels = list(snap.get("relations") or [])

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
            "sources": r_srcs,
        })

    # Assign each node its primary log source (highest weighted source) for Log Source Area shading
    for nid, n in nodes.items():
        sw = src_weights.get(nid)
        if sw:
            n["src"] = max(sw.items(), key=lambda kv: (kv[1], kv[0]))[0]

    # The map's legibility limit. The anchor and the entities of the strongest chain paths (confirmed, then high
    # likelihood, then fewest hops) are reserved first, whole paths only, up to _OVERLAY_PATHS of them; then the
    # other chain entities, key entities, the most severe, the most linked; links by severity. This one selection
    # decides what the map, its script and the note under it draw and count (audit A1, #30)
    raw_chains = (snap.get("assessment") or {}).get("chains") or {}
    reached = _reached_paths(raw_chains) if raw_chains.get("anchor") else []
    ids_by_low = {}
    for n in nodes.values():
        ids_by_low.setdefault(str(n["label"]).lower(), []).append(n["id"])
    anchor = raw_chains.get("anchor") or {}
    anchor_id = _resolve_end(anchor.get("id"), anchor.get("label"), anchor.get("typ") or anchor.get("kind"),
                             nodes, ids_by_low)
    reserved = [anchor_id] if anchor_id else []
    resolved = [_resolve_path(p, nodes, ids_by_low) for p in reached]
    path_ids = [None if r is None else list(dict.fromkeys([x for hop in r[0] for x in hop] + ([r[1]] if r[1] else [])))
                for r in resolved]
    drawn = set()
    for i, ids in enumerate(path_ids):
        if anchor_id is None or len(drawn) >= _OVERLAY_PATHS or ids is None:   # no anchor on the map: none drawn
            continue
        extra = [x for x in ids if x not in reserved]
        if len(reserved) + len(extra) <= _MAP_NODES:
            reserved.extend(extra)
            drawn.add(i)
    chain_ids = {x for ids in path_ids if ids for x in ids}
    rank_of = {nid: k for k, nid in enumerate(reserved)}
    ranked = sorted(nodes.values(), key=lambda n: (rank_of.get(n["id"], len(rank_of)), n["id"] not in chain_ids,
                                                   not n["is_key"], sev_ord.get(n["sev"], 2), -n["deg"], n["label"]))
    keep_list = ranked[:_MAP_NODES]
    keep_ids = {n["id"] for n in keep_list}
    linked = sorted((e for e in edges if e["from"] in keep_ids and e["to"] in keep_ids),
                    key=lambda e: _EDGE_RANK.get(e["sev"], 3))
    omitted = {"nodes": len(ranked) - len(keep_list), "edges": len(edges) - min(len(linked), _MAP_EDGES)}
    edges = linked[:_MAP_EDGES]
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
    # each path carries the map nodes it was resolved to; the SVG and the print script draw those and nothing else
    graph_chains = {
        "anchor": raw_chains.get("anchor"),
        "anchor_map_id": anchor_id,
        "paths": [
            dict({k: v for k, v in p.items() if k != "cred_refs"}, drawn=i in drawn,
                 map_hops=resolved[i][0] if i in drawn else [], map_target=resolved[i][1] if i in drawn else None)
            for i, p in enumerate(reached)
        ],
    } if raw_chains.get("anchor") else {}
    return {"nodes": keep_list, "edges": edges, "chains": graph_chains, "omitted": omitted}


def _map_omissions(graph_data):
    """The sentence under the map saying what its legibility limits left out ("" when nothing)."""
    om = graph_data.get("omitted") or {}
    chains = graph_data.get("chains") or {}
    n_paths = sum(1 for p in _reached_paths(chains) if not p.get("drawn")) if chains.get("anchor") else 0
    parts = [f"{n:,} {word}" for n, word in ((om.get("nodes") or 0, "entities"), (om.get("edges") or 0, "links"),
                                            (n_paths, "chain paths")) if n]
    if not parts:
        return ""
    return ("Not drawn on this map: " + ", ".join(parts) + " (entities in the attack chain, key entities and the "
            "most severe are drawn first); the workspace graph shows them all.")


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
    reached = [p for p in _reached_paths(chains) if p.get("drawn")]      # the one selection of graph_data
    if anchor and reached:
        parts.append('<g class="pdf-chain-overlay">')
        apos = pos.get(chains.get("anchor_map_id"))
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
        for cp in reached:
            is_hi = cp.get("status") == "confirmed" or cp.get("likelihood") == "high"
            col = "#e11d48" if is_hi else "#d97706"
            for idx_h, (f_id, t_id) in enumerate(cp.get("map_hops") or [], 1):
                u_p = pos.get(f_id)
                v_p = pos.get(t_id)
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
            t_p = pos.get(cp.get("map_target"))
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
