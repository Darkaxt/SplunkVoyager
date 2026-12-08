"""
What the canvas page reads from graph.db: the change feed with clusters, cluster members and node details.

Clusters (G5): neighbours of one kind that link to exactly the same hubs, and to nothing else, are folded into one
cluster node once there are more than CLUSTER_MIN of them, so a transform that returns thousands of IPs doesn't
freeze the tab. The hubs can be one node (a seed's leaves) or a few (the values a machine's group or a two-hop's
second step searched together): the cluster links to each of them. A neighbour that also links elsewhere always
stays a node of its own. Members are read in pages, never cut.
"""
import json

from voyager.graph.entities import KINDS
from voyager.graph.store import totals

CLUSTER_MIN = 50
PAGE_MAX = 200
SIG_MAX = 8        # a value linked to more hubs than this is a hub of its own, never folded

_DEG = "((SELECT COUNT(*) FROM relations WHERE src=o.id) + (SELECT COUNT(*) FROM relations WHERE dst=o.id))"
_OTHER = "CASE WHEN x.src=o.id THEN x.dst ELSE x.src END"


def _members_sql(hubs):
    """SQL matching entities o of kind :k linked to every hub in `hubs` (entity ids) and to nothing else."""
    hs = ",".join(str(int(h)) for h in hubs)
    return ("o.kind=:k AND o.id IN (SELECT CASE WHEN r.src=:h THEN r.dst ELSE r.src END FROM relations r "
            "WHERE r.src=:h OR r.dst=:h) "
            f"AND NOT EXISTS (SELECT 1 FROM relations x WHERE x.src=o.id AND x.dst NOT IN ({hs})) "
            f"AND NOT EXISTS (SELECT 1 FROM relations x WHERE x.dst=o.id AND x.src NOT IN ({hs})) "
            f"AND (SELECT COUNT(DISTINCT {_OTHER}) FROM relations x WHERE x.src=o.id OR x.dst=o.id) = {len(hubs)}")


def _degrees(db, ids):
    out, ids = {}, list(ids)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        q = (f"SELECT o.id, {_DEG} FROM entities o WHERE o.id IN ({','.join('?' * len(chunk))})")
        out.update((r[0], r[1]) for r in db.execute(q, chunk))
    return out


def _neighbour_sets(db, ids):
    out, ids = {i: set() for i in ids}, list(ids)
    for i in range(0, len(ids), 400):
        chunk = ids[i:i + 400]
        marks = ",".join("?" * len(chunk))
        for s, d in db.execute(f"SELECT src, dst FROM relations WHERE src IN ({marks}) OR dst IN ({marks})",
                               chunk + chunk):
            if s in out:
                out[s].add(d)
            if d in out:
                out[d].add(s)
    return out


def _group_size(db, kind, hubs):
    return db.execute(f"SELECT COUNT(*) FROM entities o WHERE {_members_sql(hubs)}",
                      {"k": kind, "h": hubs[0]}).fetchone()[0]


def _hub_list(db, hubs):
    rows = {r[0]: [r[1], r[2]] for r in db.execute(
        f"SELECT id, kind, key FROM entities WHERE id IN ({','.join(str(int(h)) for h in hubs)})")}
    return sorted(rows[h] for h in hubs if h in rows)


def feed(st, since):
    """changes_since(since), with members of big groups (same kind, same hubs) replaced by cluster entries."""
    ch = st.changes_since(since)
    rels = ch["relations"]
    if not rels:
        ch["clusters"] = []
        return ch
    db = st.db
    deg = _degrees(db, {r["sid"] for r in rels} | {r["did"] for r in rels})
    kinds = {}
    for r in rels:
        kinds[r["sid"]], kinds[r["did"]] = r["src"][0], r["dst"][0]
    # a value can only be a member if one of its relations here goes to a big node and it has few links itself
    cand = {o for r in rels for o, other in ((r["sid"], r["did"]), (r["did"], r["sid"]))
            if deg.get(other, 0) > CLUSTER_MIN and deg.get(o, 0) <= SIG_MAX}
    nbrs = _neighbour_sets(db, cand)
    deg.update(_degrees(db, {h for s in nbrs.values() for h in s} - deg.keys()))
    sizes, clusters, hidden = {}, {}, set()
    for o, hubs in nbrs.items():
        if not hubs or len(hubs) > SIG_MAX or any(deg.get(h, 0) <= CLUSTER_MIN for h in hubs):
            continue
        sig = (kinds[o], tuple(sorted(hubs)))
        if sig not in sizes:
            sizes[sig] = _group_size(db, sig[0], list(sig[1]))
        if sizes[sig] > CLUSTER_MIN:
            cid = f"{sig[0]}-{'.'.join(map(str, sig[1]))}"
            if cid not in clusters:
                hl = _hub_list(db, sig[1])
                clusters[cid] = {"cluster": cid, "of": hl[0], "hubs": hl, "kind": sig[0], "size": sizes[sig]}
            hidden.add(o)
    ch["relations"] = [r for r in rels if r["sid"] not in hidden and r["did"] not in hidden]
    if hidden:
        gone = {tuple(e) for r in rels for e, i in ((r["src"], r["sid"]), (r["dst"], r["did"])) if i in hidden}
        ch["entities"] = [e for e in ch["entities"] if (e["kind"], e["key"]) not in gone]
    ch["clusters"] = list(clusters.values())
    return ch


def _parse_cluster(db, cid):
    try:
        kind, ids = cid.split("-", 1)
        hubs = [int(x) for x in ids.split(".")]
    except ValueError:
        return None
    if kind not in KINDS or not 0 < len(hubs) <= SIG_MAX or len(set(hubs)) != len(hubs):
        return None
    if len(_hub_list(db, hubs)) != len(hubs):
        return None
    return kind, hubs


def cluster_members(st, cid, offset=0, limit=50):
    """One page of a cluster's members, most events first, each with its relation to every hub. None for an unknown
    cluster id."""
    db = st.db
    parsed = _parse_cluster(db, cid)
    if parsed is None:
        return None
    kind, hubs = parsed
    limit = max(1, min(PAGE_MAX, int(limit)))
    args = {"k": kind, "h": hubs[0], "lim": limit, "off": max(0, int(offset))}
    q = ("SELECT o.id, o.kind, o.key, (SELECT MAX(count) FROM (SELECT " + totals("x.id") + " FROM relations x "
         "WHERE x.src=o.id OR x.dst=o.id)) count FROM entities o WHERE " + _members_sql(hubs)
         + " ORDER BY count DESC, o.key LIMIT :lim OFFSET :off")
    members = []
    for m in db.execute(q, args):
        rels = [{"rel_id": r["id"], "rel": r["rel"], "hub": [r["kind"], r["key"]], "count": r["count"]}
                for r in db.execute("SELECT x.id, x.rel, h.kind, h.key, " + totals("x.id") + " FROM relations x "
                                    f"JOIN entities h ON h.id = {_OTHER.replace('o.id', ':o')} "
                                    "WHERE x.src=:o OR x.dst=:o ORDER BY count DESC, x.id", {"o": m["id"]})]
        members.append({"kind": m["kind"], "key": m["key"], "count": m["count"], "rel_id": rels[0]["rel_id"],
                        "rel": rels[0]["rel"], "rels": rels})
    hl = _hub_list(db, hubs)
    return {"cluster": cid, "of": hl[0], "hubs": hl, "kind": kind, "size": _group_size(db, kind, hubs),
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
