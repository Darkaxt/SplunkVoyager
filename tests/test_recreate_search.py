"""Per-search discard and recreate (owner: "destroy and recreate the searches if needed").

A selected value's search is thrown away and run again with exactly the definition it was first run with (absolute
bounds, filters, limits), never the investigation's defaults; values searched together with it that stay keep their
results; a stopped discard or search goes on where it stopped; and throwing a large search away keeps the database
log small. Splunk is replaced by an in-process export that serves invented events."""
import json
import os
import re
import sqlite3
import sys
import tempfile
import unittest
import zlib
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import mapper_store as ms  # noqa: E402
from voyager import pivot_graph as pg  # noqa: E402
from voyager import splunk_export  # noqa: E402

A, B, C, D = "198.51.100.23", "jdoe", "ws-01", "ws-02"
DAY = datetime(2026, 10, 21, tzinfo=timezone.utc)
E0 = int(DAY.timestamp())
NARROW = (E0, E0 + 12 * 3600)            # the first twelve hours only


def ev(h, raw, st="fw:traffic", idx="net"):
    t = datetime.fromtimestamp(E0 + h * 3600 + 300, timezone.utc).isoformat()
    return {"_time": t, "_raw": raw, "host": "fw-01", "sourcetype": st, "index": idx}


UNIVERSE = ([ev(h, f"src={A} user={B} action=allowed dst=192.0.2.{h}") for h in range(1, 7)]
            + [ev(h, f"src={A} action=allowed dst=203.0.113.{h} dport=443") for h in range(1, 7)]
            + [ev(h, f"session opened for user {B} on ws-0{h % 3}", st="linux:secure", idx="os") for h in range(1, 7)]
            + [ev(20, f"src={A} action=denied dst=203.0.113.99 late")])          # outside the narrow bounds


def epoch(e):
    return int(datetime.fromisoformat(e["_time"]).timestamp())


class FakeSplunk:
    """run_export() in place of the exporter: serves UNIVERSE within the bounds it is given, through the sink, and
    leaves a finished manifest. Every call is recorded; fail(out_dir) makes one return 1 (a stopped pull)."""

    def __init__(self):
        self.calls, self.fail, self.gone = [], None, set()

    def __call__(self, args, query, out_dir, earliest, latest, chunk, fmt, masks=(), windows=None, sink=None):
        out_dir = Path(out_dir)
        self.calls.append({"dir": out_dir, "earliest": earliest, "latest": latest, "chunk": chunk})
        if self.fail and self.fail(out_dir):
            return 1
        lo, hi = splunk_export.parse_time(earliest), splunk_export.parse_time(latest)
        gdir = out_dir.parent if out_dir.name == "stage1" else out_dir.parent.parent
        case = json.loads((gdir.parent.parent / "case.json").read_text(encoding="utf-8"))
        members = {str(s["gi"]): s["value"] for s in case["seeds"] if s.get("group") == gdir.name}
        evs = [e for e in UNIVERSE if lo <= epoch(e) < hi and e["_raw"] not in self.gone]
        if out_dir.name == "stage1":
            acc = {}
            for e in evs:
                hit = [gi for gi, v in members.items() if v in e["_raw"]]
                if not hit:
                    continue
                k = (e["index"], e["sourcetype"], epoch(e) // 3600 * 3600)
                r = acc.setdefault(k, {"index": k[0], "sourcetype": k[1], "count": 0,
                                       "_time": datetime.fromtimestamp(k[2], timezone.utc).isoformat()})
                r["count"] += 1
                for gi in hit:
                    r[f"s{gi}"] = r.get(f"s{gi}", 0) + 1
            rows = [{k: str(v) for k, v in r.items()} for r in acc.values()]
        else:
            idx, st = re.search(r'index="([^"]+)" sourcetype="([^"]+)"', query).groups()
            take = re.findall(r',"(\d+)",null\(\)', query)
            rows = []
            for e in evs:
                tags = [gi for gi in take if members.get(gi) and members[gi] in e["_raw"]]
                if (e["index"], e["sourcetype"]) == (idx, st) and tags:
                    rows.append({**e, "voyager_seeds": tags})
        s = sink()
        try:
            w = {"n": 1, "earliest": lo, "latest": hi}
            s.begin(w)
            s.rows(rows)
            s.commit(w, len(rows))
        finally:
            s.close()
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "manifest.json").write_text(json.dumps({
            "query_sha256": splunk_export.query_hash(query), "earliest": lo, "latest": hi,
            "windows": [{"n": 1, "earliest": lo, "latest": hi, "state": "done"}]}), encoding="utf-8")
        return 0


def run(case, *argv):
    """pivot_graph's command line, in this process."""
    with mock.patch.object(sys, "argv", ["pivot_graph", argv[0], str(case), *argv[1:]]):
        pg.main()


def table(cdir, sql, *a):
    con = sqlite3.connect(Path(cdir) / "mapper.db")
    try:
        return sorted(con.execute(sql, a).fetchall())
    finally:
        con.close()


def run_rows(cdir, prefix, tag=None):
    """Everything the runs under prefix keep, table by table (for one tag when given)."""
    out = {}
    for t in ("s1", "pt", "pt_bin", "ent", "ent_bin", "kind", "kind_bin", "seen"):
        cols = [r[1] for r in table(cdir, f"PRAGMA table_info({t})")]
        where = "substr(run, 1, ?) = ?"
        args = [len(prefix) + 1, prefix + "/"]
        if tag is not None and "tag" in cols:
            where += " AND tag = ?"
            args.append(tag)
        elif tag is not None and t == "s1":
            where += " AND col = ?"
            args.append(f"s{tag}")
        elif tag is not None:
            continue
        out[t] = table(cdir, f"SELECT * FROM {t} WHERE {where}", *args)
    return out


def all_rows(cdir, prefix):
    """Every row any table keeps for the runs under prefix."""
    out = {}
    for (t,) in table(cdir, "SELECT name FROM sqlite_master WHERE type = 'table'"):
        if "run" in [r[1] for r in table(cdir, f"PRAGMA table_info({t})")]:
            n = table(cdir, f"SELECT count(*) FROM {t} WHERE run = ? OR substr(run, 1, ?) = ?",
                      prefix, len(prefix) + 1, prefix + "/")[0][0]
            if n:
                out[t] = n
    return out


def agg(cdir):
    """What the case tells of each value, whatever search holds it: events per kind, entities, events tagged,
    stage-1 counts, value pairs."""
    case = json.loads((Path(cdir) / "case.json").read_text(encoding="utf-8"))
    out = {}
    for sd in case["seeds"]:
        pre, tag = f"groups/{sd['group']}/", str(sd["gi"])
        q = lambda sql: table(cdir, sql, len(pre), pre, tag)[0][0] or 0      # noqa: E731
        out[sd["value"]] = (q("SELECT sum(n) FROM kind WHERE substr(run, 1, ?) = ? AND tag = ?"),
                            q("SELECT sum(n) FROM ent WHERE substr(run, 1, ?) = ? AND tag = ?"),
                            q("SELECT count(*) FROM ent_sample WHERE substr(run, 1, ?) = ? AND tag = ?"),
                            q("SELECT sum(nev) FROM pt WHERE substr(run, 1, ?) = ? AND tag = ?"),
                            q("SELECT count(*) FROM kind_ex WHERE substr(run, 1, ?) = ? AND tag = ?"),
                            q("SELECT sum(n) FROM co WHERE substr(run, 1, ?) = ? AND tag = ?"),
                            table(cdir, "SELECT sum(n) FROM s1 WHERE substr(run, 1, ?) = ? AND col = ?",
                                  len(pre), pre, f"s{tag}")[0][0])
    return out


def pairs(cdir):
    """Each pair of values met in one event, with how many events, whichever run holds it."""
    return table(cdir, "SELECT a, b, sum(n) FROM co GROUP BY a, b")


def orphans(cdir):
    return table(cdir, "SELECT id FROM sample_ev WHERE id NOT IN (SELECT ev FROM ent_sample UNION SELECT ev FROM "
                       "co_sample UNION SELECT ev FROM kind WHERE ev IS NOT NULL UNION SELECT ev FROM kind_ex)")


class RecreateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.inv = Path(self.tmp.name, "inv")
        self.case = self.inv / "entities"
        (self.inv / "jobs").mkdir(parents=True)
        self.inv_json = {"slug": "inv", "name": "Case", "earliest": "-7d", "latest": "now", "notes": "keep me"}
        (self.inv / "investigation.json").write_text(json.dumps(self.inv_json), encoding="utf-8")
        self.splunk = FakeSplunk()
        p = mock.patch.object(pg, "run_export", self.splunk)
        p.start()
        self.addCleanup(p.stop)
        # C searched first, alone, over the whole day: another search, which owns events B's search finds too
        run(self.case, "seeds", "--earliest", str(E0), "--latest", str(E0 + 86400), "--", C)
        self.splunk.calls.clear()
        # A and B searched together over the narrow bounds; a source over 2 events is pulled only when forced
        run(self.case, "seeds", "--earliest", str(NARROW[0]), "--latest", str(NARROW[1]), "--max-events", "2",
            "--include", "fw:traffic", "--include", "linux:secure", "--", A, B)
        self.first = list(self.splunk.calls)
        self.splunk.calls.clear()

    def seeds(self):
        return {s["value"]: s for s in json.loads((self.case / "case.json").read_text(encoding="utf-8"))["seeds"]}

    def case_json(self):
        return json.loads((self.case / "case.json").read_text(encoding="utf-8"))

    def test_one_seed_of_a_shared_search_recreates_that_search_with_the_same_results(self):
        old = self.seeds()
        g = old[A]["group"]
        c_rows = run_rows(self.case, f"groups/{old[C]['group']}")
        before = agg(self.case)
        self.assertTrue(before[A][0] and before[B][0])
        run(self.case, "recreate", "--", A)
        new = self.seeds()
        # the search A was part of is made again whole, with the same definition and members: unchanged input
        # gives the same counts for every value, nothing counted twice
        self.assertEqual(agg(self.case), before)
        self.assertNotEqual(new[A]["group"], g)
        self.assertEqual(new[A]["group"], new[B]["group"])
        for k in ("value", "slug", "earliest", "latest", "search"):
            self.assertEqual(new[B].get(k), old[B].get(k))
        self.assertEqual(new[C], old[C])                                      # another search: untouched
        self.assertEqual(run_rows(self.case, f"groups/{old[C]['group']}"), c_rows)
        self.assertEqual(all_rows(self.case, f"groups/{g}"), {})              # nothing left of the old search
        self.assertEqual({(c["earliest"], c["latest"]) for c in self.splunk.calls},
                         {(str(NARROW[0]), str(NARROW[1]))})
        self.assertEqual(orphans(self.case), [])
        self.assertNotIn("recreate", self.case_json())
        self.assertEqual(json.loads((self.inv / "investigation.json").read_text(encoding="utf-8")), self.inv_json)

    def test_events_splunk_no_longer_returns_are_gone_after_the_search_is_made_again(self):
        before = agg(self.case)
        g = self.seeds()[A]["group"]
        self.splunk.gone = {e["_raw"] for e in UNIVERSE if "dport=443" in e["_raw"] and epoch(e) < E0 + 4 * 3600}
        self.assertEqual(len(self.splunk.gone), 3)
        run(self.case, "recreate", "--", A)
        after = agg(self.case)
        self.assertEqual(after[A][0], before[A][0] - 3)                      # no stale evidence of them stays
        self.assertEqual(after[B], before[B])
        self.assertEqual(all_rows(self.case, f"groups/{g}"), {})

    def test_a_narrower_search_keeps_its_own_bounds_and_options_not_the_investigations(self):
        run(self.case, "recreate", "--", A, B)           # the whole group: discarded and searched again
        st1 = [c for c in self.splunk.calls if c["dir"].name == "stage1"]
        self.assertEqual(len(st1), 1)
        self.assertEqual((st1[0]["earliest"], st1[0]["latest"]), (str(NARROW[0]), str(NARROW[1])))
        old_st1 = next(c for c in self.first if c["dir"].name == "stage1")
        self.assertEqual((old_st1["earliest"], old_st1["latest"], old_st1["chunk"]),
                         (st1[0]["earliest"], st1[0]["latest"], st1[0]["chunk"]))
        raw = sorted(c["dir"].name for c in self.splunk.calls if c["dir"].name != "stage1")
        self.assertEqual(raw, sorted(c["dir"].name for c in self.first if c["dir"].name != "stage1"))
        self.assertTrue(any("fw_traffic" in r for r in raw))      # forced by --include over --max-events 2
        late = table(self.case, "SELECT count(*) FROM kind WHERE tmax >= ?", NARROW[1])[0][0]
        self.assertEqual(late, 0)                                 # nothing from outside the bounds
        self.assertEqual(len([p for p in (self.case / "groups").iterdir()]), 2)   # the old folder gone; C's stays
        self.assertEqual(orphans(self.case), [])

    def test_a_search_from_an_earlier_version_is_recreated_from_its_own_manifest_and_job(self):
        case = self.case_json()
        for s in case["seeds"]:
            s.pop("search", None)
            s["earliest"], s["latest"] = "-90d", "now"           # relative: today they mean something else
        for g in case["groups"].values():
            g.pop("search", None)
        (self.case / "case.json").write_text(json.dumps(case), encoding="utf-8")
        job = self.inv / "jobs" / "entities-20261021-000000"
        job.mkdir()
        job.joinpath("job.json").write_text(json.dumps({"status": "done", "steps": [{"argv": [
            "python", "-m", "voyager.pivot_graph", "seeds", str(self.case), "--earliest=-90d", "--latest=now",
            "--max-events", "2", "--include=fw:traffic", "--include", "linux:secure", "--", A, B]}]}), encoding="utf-8")
        self._recreate_job()
        run(self.case, "recreate", "--", A, B)
        st1 = [c for c in self.splunk.calls if c["dir"].name == "stage1"]
        self.assertEqual((st1[0]["earliest"], st1[0]["latest"]), (str(NARROW[0]), str(NARROW[1])))
        self.assertTrue(any("fw_traffic" in c["dir"].name for c in self.splunk.calls))

    def _recreate_job(self):
        """The job the workbench writes before it starts a recreate: newer, and without search options."""
        jd = self.inv / "jobs" / "entities-20261216-000000"
        jd.mkdir()
        jd.joinpath("job.json").write_text(json.dumps({"status": "failed", "steps": [{"argv": [
            "python", "-m", "voyager.pivot_graph", "recreate", str(self.case), "--base", "https://splunk.example",
            "--", A]}]}), encoding="utf-8")

    def _seeds_job(self, name, *opts, status="done"):
        jd = self.inv / "jobs" / name
        jd.mkdir()
        jd.joinpath("job.json").write_text(json.dumps({"status": status, "steps": [{"argv": [
            "python", "-m", "voyager.pivot_graph", "seeds", str(self.case), f"--earliest={NARROW[0]}",
            f"--latest={NARROW[1]}", *opts, "--", A, B]}]}), encoding="utf-8")

    def _legacy(self, job=True, manifest=True):
        case = self.case_json()
        for sd in case["seeds"]:
            sd.pop("search", None)
        for g in case["groups"].values():
            g.pop("search", None)
        (self.case / "case.json").write_text(json.dumps(case), encoding="utf-8")
        if job:
            self._seeds_job("entities-20261021-000000", "--max-events", "2")
        self._recreate_job()
        if not manifest:
            for m in (self.case / "groups").glob("*/stage1/manifest.json"):
                m.unlink()
        return case

    def assert_untouched(self, before):
        g = next(s for s in before["seeds"] if s["value"] == A)["group"]
        rows = run_rows(self.case, f"groups/{g}")
        run(self.case, "recreate", "--", A)
        self.assertEqual(self.splunk.calls, [])
        after = self.case_json()
        self.assertTrue(after.pop("recreate_skipped").get(A))             # told why, on the page too
        self.assertEqual(after, before)                                   # nothing detached, no marker
        self.assertEqual(run_rows(self.case, f"groups/{g}"), rows)       # nothing discarded

    def test_a_search_whose_options_were_not_recorded_is_left_untouched(self):
        self.assert_untouched(self._legacy(job=False))

    def test_a_search_whose_bounds_were_not_recorded_is_left_untouched(self):
        self.assert_untouched(self._legacy(manifest=False))

    def test_a_search_whose_jobs_disagree_is_left_untouched(self):
        before = self._legacy()
        self._seeds_job("entities-20261022-000000", "--max-events", "500")     # same range, other options
        self.assert_untouched(before)

    def test_two_searches_made_alike_and_selected_together_stay_two_searches_across_a_retry(self):
        # D searched on its own with exactly A and B's settings: another search that happens to look the same
        run(self.case, "seeds", "--earliest", str(NARROW[0]), "--latest", str(NARROW[1]), "--max-events", "2",
            "--include", "fw:traffic", "--include", "linux:secure", "--", D)
        self.splunk.calls.clear()
        old = self.seeds()
        self.assertNotEqual(old[A]["group"], old[D]["group"])
        self.assertEqual(old[A]["search"], old[D]["search"])
        before = agg(self.case)
        pairs_before = pairs(self.case)
        self.splunk.fail = lambda d: d.name != "stage1"
        with self.assertRaises(SystemExit):
            run(self.case, "recreate", "--", A, D)
        self.splunk.fail = None
        run(self.case, "recreate")
        new = self.seeds()
        self.assertEqual(new[A]["group"], new[B]["group"])
        self.assertNotEqual(new[A]["group"], new[D]["group"])            # not merged into one search
        groups = self.case_json()["groups"]
        self.assertEqual(groups[new[A]["group"]]["values"], [A, B])
        self.assertEqual(groups[new[D]["group"]]["values"], [D])
        # every count per value is the same; a pair of values is told once, by whichever search now meets it
        # first (D was not a value yet when A and B were first searched, so its pair with B was D's then)
        cut = lambda a: {v: t[:5] + t[6:] for v, t in a.items()}                 # noqa: E731
        self.assertEqual(cut(agg(self.case)), cut(before))
        self.assertEqual(pairs(self.case), pairs_before)
        self.assertNotIn("recreate", self.case_json())

    def test_a_search_is_skipped_whole_when_one_of_its_values_lacks_a_record(self):
        before = self._legacy(job=False)
        jd = self.inv / "jobs" / "entities-20261021-000000"           # a record of B alone, none of A
        jd.mkdir()
        jd.joinpath("job.json").write_text(json.dumps({"status": "done", "steps": [{"argv": [
            "python", "-m", "voyager.pivot_graph", "seeds", str(self.case), f"--earliest={NARROW[0]}",
            f"--latest={NARROW[1]}", "--max-events", "2", "--", B]}]}), encoding="utf-8")
        g = self.seeds()[A]["group"]
        rows = run_rows(self.case, f"groups/{g}")
        run(self.case, "recreate", "--", A, B)
        self.assertEqual(self.splunk.calls, [])
        after = self.case_json()
        self.assertEqual(set(after.pop("recreate_skipped")), {A, B})     # both told, neither discarded
        self.assertEqual(after, before)
        self.assertEqual(run_rows(self.case, f"groups/{g}"), rows)

    def test_a_stopped_search_goes_on_with_the_same_definition(self):
        self.splunk.fail = lambda d: d.name != "stage1"
        with self.assertRaises(SystemExit):
            run(self.case, "recreate", "--", A)
        self.assertEqual(self.case_json()["recreate"]["phase"], "search")
        self.assertFalse(self.seeds()[A].get("done"))
        self.splunk.fail, self.splunk.calls = None, []
        run(self.case, "recreate")                         # a retry names nothing: it finishes what was started
        self.assertTrue(self.splunk.calls)
        self.assertEqual({(c["earliest"], c["latest"]) for c in self.splunk.calls},
                         {(str(NARROW[0]), str(NARROW[1]))})
        self.assertTrue(self.seeds()[A]["done"])
        self.assertNotIn("recreate", self.case_json())

    def test_a_discard_stopped_midway_finishes_on_retry(self):
        g = self.seeds()[A]["group"]
        n = {"batches": 0}

        def stop(db):
            n["batches"] += 1
            if n["batches"] == 2:
                raise KeyboardInterrupt
        with mock.patch.object(ms, "DROP_BATCH", 3), mock.patch.object(ms, "_DROP_HOOK", stop):
            with self.assertRaises(KeyboardInterrupt):
                run(self.case, "recreate", "--", A, B)
        self.assertEqual(self.case_json()["recreate"]["phase"], "discard")
        self.assertFalse(self.splunk.calls)
        run(self.case, "recreate")
        self.assertEqual({k: v for k, v in run_rows(self.case, f"groups/{g}").items() if v}, {})
        self.assertFalse((self.case / "groups" / g).exists())
        self.assertTrue(all(s["done"] for s in self.seeds().values()))
        self.assertEqual(orphans(self.case), [])
        self.assertNotIn("recreate", self.case_json())


class BoundedDiscardTest(unittest.TestCase):
    """Throwing a large search away commits in small batches: the log never holds the whole search."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cdir = Path(self.tmp.name)
        con = sqlite3.connect(self.cdir / "mapper.db")
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(ms.SCHEMA)
        con.execute("CREATE TABLE IF NOT EXISTS pull_window (run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, "
                    "latest REAL, records INTEGER, finished TEXT, PRIMARY KEY (run, n))")
        big, peer = "groups/g01_big/raw/net__fw", "groups/g02_peer/raw/net__fw"
        pad = "x" * 200
        con.executemany("INSERT INTO ent_bin VALUES (?,?,?,?,?,?)",
                        [(big, "0", "ip", f"192.0.2.{i % 250}-{i}-{pad}", i, 1) for i in range(20000)])
        con.executemany("INSERT INTO seen VALUES (?,?,?,?)",
                        [("net", "fw", i.to_bytes(12, "big"), big) for i in range(20000)])
        con.executemany("INSERT INTO sample_ev (id, h, t, raw) VALUES (?,?,?,?)",
                        [(i, b"h%d" % i, i, "r" * 1000) for i in range(1, 3001)])
        con.executemany("INSERT INTO ent_sample VALUES (?,?,?,?,?,?)",
                        [(big, "0", "ip", f"v{i}", 0, i) for i in range(1, 3001)])
        con.execute("INSERT INTO ent_sample VALUES (?,?,?,?,?,?)", (peer, "0", "ip", "shared", 0, 7))
        con.execute("INSERT INTO ent_bin VALUES (?,?,?,?,?,?)", (peer, "0", "ip", "shared", 1, 1))
        con.commit()
        con.close()
        self.big, self.peer = big, peer

    def test_discarding_a_large_search_keeps_the_log_small_and_the_peer_whole(self):
        wal = []
        with mock.patch.object(ms, "_DROP_HOOK", lambda db: wal.append(Path(str(db) + "-wal").stat().st_size)):
            ms.drop(self.cdir, "groups/g01_big")
        self.assertGreater(len(wal), 10)
        db = (self.cdir / "mapper.db").stat().st_size
        self.assertLess(max(wal), 2 * 2**20)
        self.assertGreater(db, 5 * max(wal))
        self.assertEqual(table(self.cdir, "SELECT count(*) FROM ent_bin WHERE run = ?", self.big), [(0,)])
        self.assertEqual(table(self.cdir, "SELECT count(*) FROM seen"), [(0,)])
        self.assertEqual(table(self.cdir, "SELECT count(*) FROM ent_bin WHERE run = ?", self.peer), [(1,)])
        self.assertEqual(table(self.cdir, "SELECT id FROM sample_ev"), [(7,)])    # the peer's example stays

    def test_a_reader_holding_the_log_stops_the_discard_and_a_rerun_finishes_it(self):
        reader = sqlite3.connect(self.cdir / "mapper.db")
        self.addCleanup(reader.close)
        reader.execute("BEGIN")
        reader.execute("SELECT count(*) FROM ent_bin").fetchone()          # pins the log: it can't be emptied
        with mock.patch.object(ms, "CHECKPOINT_WAIT_MS", 0):
            with self.assertRaisesRegex(ms.DropBusy, "again"):
                ms.drop(self.cdir, "groups/g01_big")
        reader.rollback()
        reader.close()
        ms.drop(self.cdir, "groups/g01_big")
        self.assertEqual(table(self.cdir, "SELECT count(*) FROM ent_bin WHERE run = ?", self.big), [(0,)])
        self.assertEqual(table(self.cdir, "SELECT id FROM sample_ev"), [(7,)])

    def test_moving_shared_sign_in_events_to_the_staying_search_is_batched_too(self):
        from voyager.analyzers.auth import store as auth
        big, peer = "groups/g01_big/raw/os__auth", "groups/g02_peer/raw/os__auth"
        con = sqlite3.connect(self.cdir / "mapper.db")
        auth.create(con)
        lines, keys = [], []
        for i in range(6000):
            k = i.to_bytes(12, "big")
            keys.append(k)
            lines.append((E0 + i, json.dumps([E0 + i, k.hex(), {"sourcetype": "linux:secure", "kind": "logon",
                                                                 "user": f"u{i}", "pad": os.urandom(150).hex()}])))
        con.executemany("INSERT INTO auth_seen VALUES (?,?)", [(k, big) for k in keys])
        con.executemany("INSERT INTO auth_dup VALUES (?,?)", [(k, peer) for k in keys])
        for i in range(0, len(lines), auth.AUTH_BLOCK):
            auth._auth_blocks(con, big, lines[i:i + auth.AUTH_BLOCK])
        con.commit()
        con.close()
        wal = []
        with mock.patch.object(ms, "DROP_BATCH", 500), \
                mock.patch.object(ms, "_DROP_HOOK", lambda db: wal.append(Path(str(db) + "-wal").stat().st_size)):
            ms.drop(self.cdir, "groups/g01_big")
        self.assertEqual(table(self.cdir, "SELECT count(*), min(run) FROM auth_seen"), [(6000, peer)])
        moved = 0
        for (data,) in table(self.cdir, "SELECT data FROM auth_block WHERE run = ?", peer):
            moved += len(zlib.decompress(data).split(b"\n"))
        self.assertEqual(moved, 6000)
        self.assertGreaterEqual(len(wal), 12)
        self.assertLess(max(wal), 512 << 10)                # all 6000 at once would take about 1.4 MB


class WorkbenchRecreateTest(unittest.TestCase):
    def setUp(self):
        from app.services import workbench as wb
        self.wb = wb
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "investigations"
        for p in (mock.patch.object(wb.core, "INV_ROOT", root), mock.patch.object(wb.jobs, "_spawn", lambda jd: None),
                  mock.patch.object(wb.core, "_common_export_args", lambda d: ["--base", "https://splunk.example"])):
            p.start()
            self.addCleanup(p.stop)
        self.d = root / "case"
        (self.d / "jobs").mkdir(parents=True)
        (self.d / "entities").mkdir()
        (self.d / "investigation.json").write_text(json.dumps({"slug": "case", "earliest": "-7d", "latest": "now"}))
        (self.d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": A, "slug": "01_a"}]}))

    def test_the_selected_values_are_searched_again_by_their_own_definition(self):
        jid = self.wb.start_selective_parser_refresh("case", [A])
        argv = json.loads((self.d / "jobs" / jid / "job.json").read_text())["steps"][0]["argv"]
        self.assertEqual(argv[argv.index("voyager.pivot_graph") + 1], "recreate")
        self.assertFalse([a for a in argv if a.startswith("--earliest") or a.startswith("--latest")])
        self.assertEqual(argv[-2:], ["--", A])

    def test_the_page_shows_what_a_recreate_would_discard_and_what_did_not_finish(self):
        (self.d / "entities" / "case.json").write_text(json.dumps({
            "seeds": [{"value": A, "slug": "01_a", "group": "g01_x", "gi": 0, "earliest": "-7d", "latest": "now",
                       "search": {"earliest": NARROW[0], "latest": NARROW[1]}},
                      {"value": B, "slug": "02_b", "group": "g01_x", "gi": 1, "earliest": "-7d", "latest": "now",
                       "search": {"earliest": NARROW[0], "latest": NARROW[1]}},
                      {"value": C, "slug": "03_c", "earliest": "-7d", "latest": "now"}],
            "groups": {"g01_x": {"values": [A, B], "search": {"earliest": NARROW[0], "latest": NARROW[1]}}},
            "recreate": {"values": [B], "phase": "search"},
            "recreate_skipped": {C: "the options it was searched with"}}))
        info = self.wb.recreate_info(self.d / "entities")
        self.assertEqual(info["searches"][A]["with"], [B])
        self.assertEqual(info["searches"][A]["range"], [NARROW[0], NARROW[1]])
        self.assertIsNone(info["searches"][C]["range"])
        self.assertEqual(info["pending"], {"values": [B], "phase": "search"})
        self.assertEqual(info["skipped"], {C: "the options it was searched with"})

    def post_refresh(self, values):
        from app import create_app
        from app.models import database as _db
        from app.services import session as _sess
        paths = (_db.DB_PATH, _sess.COOKIE_DIR)
        self.addCleanup(lambda: setattr(_db, "DB_PATH", paths[0]) or setattr(_sess, "COOKIE_DIR", paths[1]))
        app = create_app(data_dir=self.tmp.name)
        c = app.test_client()
        c.environ_base["HTTP_X_VOYAGER_TOKEN"] = app.config["VOYAGER_TOKEN"]
        return c.post("/api/inv/case/parsers/refresh", json={"values": values})

    def test_finish_it_through_the_page_starts_the_pending_recreate(self):
        (self.d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": A, "slug": "01_a"}],
                                                                   "recreate": {"values": [A], "phase": "search"}}))
        r = self.post_refresh([])
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        argv = json.loads((self.d / "jobs" / r.get_json()["job"] / "job.json").read_text())["steps"][0]["argv"]
        self.assertNotIn("--", argv)

    def test_finish_it_with_nothing_pending_is_refused(self):
        r = self.post_refresh([])
        self.assertEqual(r.status_code, 400)
        self.assertFalse(list((self.d / "jobs").iterdir()))

    def test_the_parser_preview_offers_whole_searches_with_their_values_and_range(self):
        (self.d / "entities" / "case.json").write_text(json.dumps({
            "seeds": [{"value": A, "slug": "01_a", "group": "g01_x", "gi": 0},
                      {"value": B, "slug": "02_b", "group": "g01_x", "gi": 1},
                      {"value": C, "slug": "03_c", "group": "g02_y", "gi": 0}],
            "groups": {"g01_x": {"values": [A, B], "search": {"earliest": NARROW[0], "latest": NARROW[1]}},
                       "g02_y": {"values": [C], "search": {"earliest": E0, "latest": E0 + 86400}}}}))
        from voyager import storage_compact
        st = {"parsers_stale": True, "stale_runs": ["r"], "unknown_runs": [], "current_runs": [],
              "runs": [{"status": "stale", "seeds": [A]}]}
        with mock.patch.object(storage_compact, "_parsers_status", lambda ed: st):
            pv = self.wb.parser_refresh_preview("case")
        self.assertEqual(pv["searches"], [{"values": [A, B], "range": [NARROW[0], NARROW[1]]}])

    def test_an_unfinished_recreate_is_finished_without_naming_values(self):
        (self.d / "entities" / "case.json").write_text(json.dumps({"seeds": [{"value": A, "slug": "01_a"}],
                                                                   "recreate": {"values": [A], "phase": "search"}}))
        jid = self.wb.start_recreate("case", [])
        argv = json.loads((self.d / "jobs" / jid / "job.json").read_text())["steps"][0]["argv"]
        self.assertEqual(argv[argv.index("voyager.pivot_graph") + 1], "recreate")
        self.assertNotIn("--", argv)


if __name__ == "__main__":
    unittest.main()
