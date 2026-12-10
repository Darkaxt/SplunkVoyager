"""
Q1: quota-aware source profiler. Inventories the sourcetypes Splunk saw in the last 24 hours, then samples each
one into an anonymised structure report in the local outbox (nothing is sent).

    python -m voyager.sources.profiler --data-dir DATA --inv-root INVESTIGATIONS --quota-mb N [--base URL ...]

Searches run one at a time through the exporter in this process (one window, the `--quota-mb` margin); their rows
stay in memory and are dropped once read (nothing is written to disk):
- `index=* | stats count by index, sourcetype` over the last 24 hours (the inventory);
- per sourcetype, `index=* sourcetype=<quoted> | head 1000 | fields _time _raw index sourcetype source host`, the
  same `| head 1000 | fieldsummary`, and (V11) the families' signature counts over the newest 100,000 events of the last 24 hours, stats only
  (`families.signature_spl`: one row of counts comes back).
Order: sourcetypes whose report the leak check blocked (Release 10.2), then those the investigations' transforms returned unparsed (window summaries in each `graph.db`, most
events first), then by inventory count. A sourcetype profiled less than `--refresh-days` ago is skipped.
"""
import argparse
import json
import shutil
import sqlite3
import sys
import time
from pathlib import Path

from voyager import progress
from voyager import pull
from voyager.common import spl_quote
from voyager.sources import github
from voyager import families
from voyager.sources.anonymise import Blocked, ValueSet, anonymised_body
from voyager.sources.shape import Profile
from voyager.sources.store import open_sources, shape_hash

EARLIEST = "-24h"
INVENTORY_SPL = "index=* | stats count by index, sourcetype"
NAME_FIELDS = ("index", "sourcetype", "source", "host")


def sample_spl(sourcetype) -> str:
    return f"index=* sourcetype={spl_quote(sourcetype)} | head 1000 | fields _time _raw index sourcetype source host"


def summary_spl(sourcetype) -> str:
    return f"index=* sourcetype={spl_quote(sourcetype)} | head 1000 | fieldsummary"


def parse(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--inv-root", default="", help="investigations folder (unparsed sourcetypes go first)")
    ap.add_argument("--quota-mb", type=int, default=0, help="Splunk search-disk margin, passed to the exporter")
    ap.add_argument("--refresh-days", type=float, default=7)
    ap.add_argument("--key-words", default="", help="the owner's extra generic key words (shape_key_words)")
    ap.add_argument("--families", default="", help="the owner's source families (source_families: st-x=http)")
    github.add_post_args(ap)
    ap.add_argument("--base")
    ap.add_argument("--locale")
    ap.add_argument("--app")
    ap.add_argument("--poll", type=int, default=15)
    return ap.parse_args(argv)


class ProfileSink:
    """The exporter's window sink for one profiler search (voyager.pull protocol): the rows stay in memory (each
    search is `| head 1000` or a fieldsummary, one window), never on disk."""

    def __init__(self):
        self.kept, self.window = [], []

    def done(self, n):
        return False

    def begin(self, w):
        self.window = []

    def rows(self, rows):
        for r in rows:
            if isinstance(r, dict) and isinstance(r.get("result"), dict):
                r = r["result"]
            if isinstance(r, dict):
                self.window.append(r)

    def commit(self, w, records):
        self.kept.extend(self.window)
        self.window = []

    def abort(self, w):
        self.window = []


def search(a, work: Path, spl: str, consume, log):
    """Run one search in this process; hand its rows to `consume`; keep nothing. Returns True when it finished."""
    out = work / f"s-{time.time_ns()}"
    out.mkdir(parents=True)
    sink = ProfileSink()
    try:
        try:
            rc = pull.run_pull(pull.session(a.base, a.locale), spl, out, EARLIEST, "now", sink, grow=False,
                               quota_mb=a.quota_mb, max_jobs=1, app=a.app, poll=a.poll)
        except Exception as e:
            log(f"  the search failed ({type(e).__name__}: {e})")
            return False
        if rc != 0:
            log(f"  the search failed (exporter exit {rc})")
            return False
        consume(sink.kept)
        return True
    finally:
        shutil.rmtree(out, ignore_errors=True)


def unparsed_sourcetypes(inv_root) -> dict:
    """Events per sourcetype in transform windows that had unparsed events, over every investigation's graph.db."""
    out: dict = {}
    if not inv_root or not Path(inv_root).is_dir():
        return out
    for db in Path(inv_root).glob("*/graph.db"):
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            try:
                rows = con.execute("SELECT summary FROM windows").fetchall()
            finally:
                con.close()
        except sqlite3.Error:
            continue
        for (summary,) in rows:
            try:
                s = json.loads(summary or "{}")
            except ValueError:
                continue
            if int(s.get("unparsed") or 0) > 0:
                for st, n in (s.get("sourcetypes") or {}).items():
                    out[st] = out.get(st, 0) + int(n or 0)
    return out


def last_inventory(data_dir) -> float:
    st = open_sources(data_dir)
    try:
        return float(st.get_meta("inventory_at") or 0)
    finally:
        st.close()


def parsers_changed(data_dir) -> bool:
    """M2: the family parsers differ from those of the last finished run (or no run recorded them)."""
    st = open_sources(data_dir)
    try:
        rec = st.get_meta("parser_versions")
    finally:
        st.close()
    try:
        return json.loads(rec) != families.versions() if rec else True
    except ValueError:
        return True


def profile_one(a, work, store, sourcetype, names, extra, log):
    prof, values, says = Profile(), ValueSet(Path(a.data_dir) / "sources"), {}
    try:
        def take_events(rows):
            for ev in rows:
                for _, v in prof.add(ev):
                    values.add(v)
                for f in NAME_FIELDS:
                    if ev.get(f):
                        names.add(str(ev[f]))

        def take_summary(rows):
            for r in rows:
                if r.get("field"):
                    says[str(r["field"])] = r

        if not search(a, work, sample_spl(sourcetype), take_events, log):
            return "failed"
        if not search(a, work, summary_spl(sourcetype), take_summary, log):
            return "failed"
        sig = []
        if not search(a, work, families.signature_spl(sourcetype), sig.extend, log):
            log("  the signature counts are left out of this report")
        ps = store.pseudonym("sourcetype", sourcetype)
        d = families.bind(prof.to_dict(), families.parse_bindings(a.families).get(ps))
        counts = families.signature_counts(sig)
        if counts:
            d["signatures"] = counts                    # V11: not part of the shape (shape_hash leaves counts out)
        try:
            body, status, reason = anonymised_body(ps, d, says, values, names, extra), "pending", ""
        except Blocked as b:
            body, status = "", "blocked"
            reason = "the leak check found a sample " + " and a ".join(b.categories) + " in the report"
        eid = store.queue(ps, "sourcetype", body, shape_hash(d), status, reason, d, "splunk")
        log(f"{ps}: {d['events']} events, {len(d['keys'])} keys -> {'unchanged' if eid is None else status}")
        return "unchanged" if eid is None else status
    finally:
        values.close()


def main(argv=None, log=print):
    a = parse(argv)
    extra = set(a.key_words.lower().split())
    work = Path(a.data_dir) / "sources" / "work"
    inventory: dict = {}
    names: set = set()

    def take_inventory(rows):
        for r in rows:
            st = str(r.get("sourcetype") or "")
            if st:
                inventory[st] = inventory.get(st, 0) + int(float(r.get("count") or 0))
                names.add(st)
                if r.get("index"):
                    names.add(str(r["index"]))

    progress.stage("Inventory of sourcetypes")
    log("Inventory: sourcetypes of the last 24 hours")
    if not search(a, work, INVENTORY_SPL, take_inventory, log):
        return 1
    store = open_sources(a.data_dir)
    try:
        store.set_meta("inventory_at", str(time.time()))
        unparsed = unparsed_sourcetypes(a.inv_root)
        blocked = {r[0] for r in store.db.execute("SELECT pseudonym FROM outbox WHERE status='blocked'")}
        # Release 10.2: blocked reports are made again first, then sources investigations could not parse
        order = sorted(inventory, key=lambda s: (store.pseudonym("sourcetype", s) not in blocked, s not in unparsed,
                                                 -unparsed.get(s, 0), -inventory[s], s))
        recent = store.profiled_since(time.time() - a.refresh_days * 86400, families.versions())
        todo = [s for s in order if store.pseudonym("sourcetype", s) not in recent]
        log(f"{len(inventory)} sourcetypes, {len(inventory) - len(todo)} profiled recently, {len(todo)} to profile")
        counts: dict = {}
        for i, st in enumerate(todo, 1):
            progress.stage("Profiling sourcetypes", i - 1, len(todo))
            log(f"[{i}/{len(todo)}] {store.pseudonym('sourcetype', st)}")
            r = profile_one(a, work, store, st, names, extra, log)
            counts[r] = counts.get(r, 0) + 1
            if r == "pending":                  # each report leaves as soon as it is made, not after the whole run
                github.post_after_job(a, log)
        store.set_meta("parser_versions", json.dumps(families.versions()))   # M2: this run used these parsers
        log("outbox: " + (", ".join(f"{n} {k}" for k, n in sorted(counts.items())) or "nothing new")
            + ("." if a.post else ". Nothing was sent: see the Sources page."))
    finally:
        store.close()
        shutil.rmtree(work, ignore_errors=True)
    github.post_after_job(a, log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
