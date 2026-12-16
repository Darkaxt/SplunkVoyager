"""Deterministic graph geometry: components, force layout, component docking, source areas and hulls."""
import math


def _components(nodes, edges, pos=None):
    """Connected components in node order (breadth first, neighbours sorted), only over nodes in `pos` when given."""
    adj = {n["id"]: set() for n in nodes}
    for e in edges:
        if e["from"] in adj and e["to"] in adj:
            adj[e["from"]].add(e["to"])
            adj[e["to"]].add(e["from"])
    seen, comps = set(), []
    for n in nodes:
        nid = n["id"]
        if nid in seen or (pos is not None and nid not in pos):
            continue
        comp, q = [], [nid]
        seen.add(nid)
        while q:
            u = q.pop(0)
            comp.append(u)
            for v in sorted(adj.get(u, ())):
                if v not in seen and (pos is None or v in pos):
                    seen.add(v)
                    q.append(v)
        comps.append(comp)
    return comps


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
    comps = _components(nodes, edges, pos)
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


def _layout_force_py(nodes, edges):
    """Deterministic component-aware Force-Directed layout matching workspace/layout.js:runLayout('force')
    with gentle same-source clustering and compact component docking (never leaves empty corners!)."""
    if not nodes:
        return {}
    comps = _components(nodes, edges)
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
