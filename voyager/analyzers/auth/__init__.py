"""The `auth` analyzer: failed, locked and successful logons per account and per source, from the Oracle, Windows
and Linux authentication logs (parsers/). It sees every pulled event (its counters cover what no parser read) and
keeps what its parsers read in the auth_* tables of mapper.db (store.py)."""
from pathlib import Path

from voyager.analyzers.auth import store
from voyager.analyzers.auth.parsers import SUBSTRINGS
from voyager.analyzers.base import Analyzer


def facts_of(events):
    """Entities (sources, accounts on a host, hosts) and relations (a source's logons to an account, an account's
    host) of the logon events, for the shared graph."""
    ents, rels = {}, {}

    def ent(kind, eid, **attributes):
        ents.setdefault((kind, eid), {"kind": kind, "id": eid, "attributes": attributes})
        return f"{kind}:{eid}"

    def rel(source, target, kind, t):
        r = rels.get((source, target, kind))
        if r is None:
            r = rels[(source, target, kind)] = {"source": source, "target": target, "kind": kind, "first": None,
                                                "last": None, "count": 0, "evidence": "auth_events.xlsx"}
        r["count"] += 1
        if t is not None:
            r["first"] = t if r["first"] is None else min(r["first"], t)
            r["last"] = t if r["last"] is None else max(r["last"], t)

    for e in events:
        if e["kind"] != "logon":
            continue
        th = e["target_host"] or ""
        acc = ent("account", f"{e['account']}@{th}", name=e["account"], host=th)
        src = (ent("ip", e["src_ip"]) if e["src_ip"] else ent("host", e["src_host"]) if e["src_host"]
               else ent("source", "(unknown)"))
        rel(src, acc, f"logon {e['result']}", e["t"])
        if th:
            rel(acc, ent("host", th), "account on", e["t"])
    return sorted(ents.values(), key=lambda x: (x["kind"], x["id"])), \
        sorted(rels.values(), key=lambda x: (x["source"], x["target"], x["kind"]))


class Auth(Analyzer):
    name = "auth"
    title = "Authentication analysis"
    listed = False          # Release 12: its logons are told in the incident report (J1); it still collects
    sourcetypes = SUBSTRINGS
    outputs = ("auth_report.html", "auth_events.xlsx", "auth_facts.json")
    labels = {"auth_report.html": "Open auth report", "auth_events.xlsx": "Auth events (Excel)",
              "auth_facts.json": "Auth facts (JSON)"}
    description = ("Failed, locked and successful logons in the mapped values' raw events (Oracle audit, listener "
                   "and alert logs, Windows Security, Linux auth)")

    def __init__(self):
        self._pulls = {}                       # (id(con), run) -> store.Pull of a sink that is open

    def _pull(self, con, run):
        p = self._pulls.get((id(con), run))
        if p is None or p.con is not con:
            p = self._pulls[(id(con), run)] = store.Pull(con, run)
        return p

    def parses(self, event):
        from voyager.analyzers.auth.parsers import parser_for
        st, raw = event.get("sourcetype") or "", event.get("_raw")
        p = parser_for(st)
        if not p or not raw:
            return False
        try:
            return bool(p(str(raw), {"t": None, "sourcetype": st, "host": event.get("host", ""), "raw": str(raw)}))
        except Exception:                         # one odd event is simply not parsed
            return False

    def open(self, con):
        store.create(con)

    def begin(self, con, run):
        self._pull(con, run).begin()

    def ingest(self, con, run, event):
        return self._pull(con, run).ingest(event)

    def commit(self, con, run):
        self._pull(con, run).commit()

    def close(self, con, run):
        self._pulls.pop((id(con), run), None)

    def drop(self, con, prefix):
        store.drop(con, prefix)

    def events(self, entities_dir):
        return store.events(entities_dir)

    def analyze(self, events, out_dir, options):
        from voyager.analyzers import facts as fx
        from voyager.analyzers.auth import report
        stats = options.get("stats")
        if stats is None:
            stats = store.stats(options["entities_dir"]) if options.get("entities_dir") else {}
        events = list(events)
        f = report.analyse(events)
        out = Path(options.get("output") or Path(out_dir) / "auth_report.html")
        report.write_events(events, out.parent)
        report.write_report(out, f, stats, options.get("title") or self.title)
        fx.write_facts(out.parent, self.name, *facts_of(events))
        return {"logons": f["logons"], "totals": f["totals"], "accounts": len(f["accounts"]),
                "sources": len(f["sources"]), "connections": len(f["connections"]), "outbound": len(f["outbound"]),
                "report": str(out)}


ANALYZER = Auth()
