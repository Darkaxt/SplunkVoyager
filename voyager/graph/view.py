"""
What the canvas page reads from graph.db: the change feed with clusters, cluster members and node details.

Clusters (G5): a hub's neighbours of one kind that connect to nothing else (leaves) are folded into one cluster
node once there are more than CLUSTER_MIN of them, so a transform that returns thousands of IPs doesn't freeze the
tab; members are read in pages, never cut. A neighbour that also links elsewhere always stays a node of its own.
"""
import json

CLUSTER_MIN = 50
PAGE_MAX = 200

_DEG = "((SELECT COUNT(*) FROM relations WHERE src=o.id) + (SELECT COUNT(*) FROM relations WHERE dst=o.id))"
_LEAVES = ("FROM relations r JOIN entities o ON o.id = CASE WHEN r.src=:h THEN r.dst ELSE r.src END "
           f"WHERE (r.src=:h OR r.dst=:h) AND o.kind=:k AND {_DEG}=1")


def _degrees(db, ids):
    out, ids = {}, list(ids)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        q = (f"SELECT o.id, {_DEG} FROM entities o WHERE o.id IN ({','.join('?' * len(chunk))})")
        out.update((r[0], r[1]) for r in db.execute(q, chunk))
    return out


def _leaf_count(db, hub, kind):
    return db.execute("SELECT COUNT(*) " + _LEAVES, {"h": hub, "k": kind}).fetchone()[0]


def feed(st, since):
    """changes_since(since), with leaf neighbours of big groups replaced by cluster entries."""
    ch = st.changes_since(since)
    rels = ch["relations"]
    if not rels:
        ch["clusters"] = []
        return ch
    db = st.db
    deg = _degrees(db, {r["sid"] for r in rels} | {r["did"] for r in rels})
    sizes, clusters, hidden, kept = {}, {}, set(), []
    for r in rels:
        ends = ((r["sid"], r["src"], r["did"], r["dst"]), (r["did"], r["dst"], r["sid"], r["src"]))
        folded = False
        for hub, hub_ent, leaf, leaf_ent in ends:
            if deg.get(leaf) != 1 or deg.get(hub, 0) <= CLUSTER_MIN:
                continue
            key = (hub, leaf_ent[0])
            if key not in sizes:
                sizes[key] = _leaf_count(db, hub, leaf_ent[0])
            if sizes[key] > CLUSTER_MIN:
                cid = f"{hub}-{leaf_ent[0]}"
                clusters[cid] = {"cluster": cid, "of": hub_ent, "kind": leaf_ent[0], "size": sizes[key]}
                hidden.add(tuple(leaf_ent))
                folded = True
                break
        if not folded:
            kept.append(r)
    ch["relations"] = kept
    ch["entities"] = [e for e in ch["entities"] if (e["kind"], e["key"]) not in hidden]
    ch["clusters"] = list(clusters.values())
    return ch


def cluster_members(st, cid, offset=0, limit=50):
    """One page of a cluster's members, most events first. None for an unknown cluster id."""
    try:
        hub_s, kind = cid.split("-", 1)
        hub = int(hub_s)
    except ValueError:
        return None
    db = st.db
    h = db.execute("SELECT kind, key FROM entities WHERE id=?", (hub,)).fetchone()
    if h is None:
        return None
    limit = max(1, min(PAGE_MAX, int(limit)))
    q = ("SELECT r.id rel_id, r.rel, o.kind, o.key, (SELECT COALESCE(SUM(count), 0) FROM provenance WHERE relation=r.id) "
         "count " + _LEAVES + " ORDER BY count DESC, o.key LIMIT :lim OFFSET :off")
    members = [dict(r) for r in db.execute(q, {"h": hub, "k": kind, "lim": limit, "off": max(0, int(offset))})]
    return {"cluster": cid, "of": [h[0], h[1]], "kind": kind, "size": _leaf_count(db, hub, kind),
            "offset": int(offset), "members": members}


def node_detail(st, kind, key, offset=0, limit=50):
    """A node, one page of its relations (most events first) and each relation's provenance with its search."""
    n = st.node(kind, key)
    if n is None:
        return None
    limit = max(1, min(PAGE_MAX, int(limit)))
    rels = st.neighbours(kind, key, None, max(0, int(offset)), limit)
    spl = {}
    for r in st.db.execute("SELECT id, meta FROM runs"):
        try:
            spl[r[0]] = json.loads(r[1]).get("spl")
        except ValueError:
            spl[r[0]] = None
    for r in rels:
        r["provenance"] = [{**p, "spl": spl.get(p["run"])} for p in st.provenance(r["id"])]
    return {"node": n, "offset": int(offset), "relations": rels}
