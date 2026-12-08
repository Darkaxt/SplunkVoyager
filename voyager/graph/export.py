"""
The investigation's graph as one JSON document (G7).

Unsanitised: every entity and relation with totals, each relation's provenance (run, window, index,
sourcetype, parser, counts, redacted excerpt) and the runs with their searches. Sanitised, for sharing outside
the team: values become placeholders as `pivot_graph build --sanitize` names them (KIND_N, numbered in order of
first sight), relations keep only kind, counts and first/last seen; provenance, excerpts, sources, runs,
attributes and the case name are left out.
"""
import json
from datetime import datetime, timezone

FORMAT = "splunktego-graph"
VERSION = 1


def _relations(st):
    q = ("SELECT r.id, se.id sid, de.id did, r.rel, COALESCE(SUM(p.count), 0) count, MIN(p.first) first, "
         "MAX(p.last) last FROM relations r JOIN entities se ON se.id=r.src JOIN entities de ON de.id=r.dst "
         "LEFT JOIN provenance p ON p.relation=r.id GROUP BY r.id HAVING count > 0 ORDER BY r.id")
    return [dict(r) for r in st.db.execute(q)]


def export_graph(st, sanitize=False, name=""):
    rels = _relations(st)
    ents = {r["id"]: (r["kind"], r["key"], r["attrs"]) for r in st.db.execute("SELECT id, kind, key, attrs FROM entities")}
    used = {i for r in rels for i in (r["sid"], r["did"])}
    out = {"format": FORMAT, "version": VERSION, "sanitized": bool(sanitize),
           "exported": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if sanitize:
        first = {}
        for r in rels:
            for i in (r["sid"], r["did"]):
                f = r["first"] if r["first"] is not None else float("inf")
                first[i] = min(first.get(i, f), f)
        counters, label = {}, {}
        for i in sorted(used, key=lambda i: (first[i], i)):
            kind = ents[i][0]
            counters[kind] = counters.get(kind, 0) + 1
            label[i] = f"{kind.upper()}_{counters[kind]}"
        out["entities"] = [{"kind": ents[i][0], "key": label[i]} for i in sorted(used, key=lambda i: label[i])]
        out["relations"] = [{"src": label[r["sid"]], "dst": label[r["did"]], "rel": r["rel"], "count": r["count"],
                             "first": r["first"], "last": r["last"]} for r in rels]
        return out
    prov = {}
    for p in st.db.execute("SELECT p.relation, p.run, p.n, p.idx, p.sourcetype, p.parser, p.parser_version, p.count, "
                           "p.first, p.last, p.excerpt, w.earliest, w.latest FROM provenance p LEFT JOIN windows w "
                           "ON w.run=p.run AND w.n=p.n ORDER BY p.relation, p.last DESC"):
        d = dict(p)
        prov.setdefault(d.pop("relation"), []).append(d)
    out["name"] = name
    out["entities"] = [{"kind": k, "key": key, "attrs": json.loads(a or "{}")}
                       for i, (k, key, a) in sorted(ents.items()) if i in used]
    out["relations"] = [{"src": list(ents[r["sid"]][:2]), "dst": list(ents[r["did"]][:2]), "rel": r["rel"],
                         "count": r["count"], "first": r["first"], "last": r["last"], "provenance": prov.get(r["id"], [])}
                        for r in rels]
    out["runs"] = [{"id": r["id"], "created": r["created"], "meta": json.loads(r["meta"])}
                   for r in st.db.execute("SELECT id, created, meta FROM runs ORDER BY created")]
    return out
