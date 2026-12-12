"""Q6: parser coverage over what every investigation's entity mapper pulled (and older transform windows), per run and rolling (event-weighted)."""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.sources.coverage import coverage  # noqa: E402


def graph(inv_root, slug, runs):
    """runs: [(run id, created, [(events per sourcetype, parsed), ...])]"""
    d = Path(inv_root) / slug
    d.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(d / "graph.db")
    con.executescript("CREATE TABLE runs (id TEXT PRIMARY KEY, created REAL NOT NULL, meta TEXT NOT NULL DEFAULT '{}');"
                      "CREATE TABLE windows (run TEXT NOT NULL, n INTEGER NOT NULL, earliest REAL, latest REAL, "
                      "spl_hash TEXT, summary TEXT, version INTEGER NOT NULL, PRIMARY KEY (run, n));")
    for rid, created, windows in runs:
        con.execute("INSERT INTO runs (id, created) VALUES (?, ?)", (rid, created))
        for n, (sts, parsed, *per) in enumerate(windows):
            total = sum(sts.values())
            s = {"events": total, "parsed": parsed, "unparsed": total - parsed, "sourcetypes": sts}
            if per:
                s["parsed_sourcetypes"] = per[0]
            con.execute("INSERT INTO windows (run, n, summary, version) VALUES (?, ?, ?, 1)", (rid, n, json.dumps(s)))
    con.commit()
    con.close()


def mapper(inv_root, slug, pulls):
    """pulls: {run: (sourcetype, [(kind signature, events, read by a family)])}: an investigation's mapper.db (spec
    R13: what the entity mapper pulled, each kind read by a family or not)."""
    ed = Path(inv_root) / slug / "entities"
    ed.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(ed / "mapper.db")
    con.executescript("CREATE TABLE kind (run TEXT, tag TEXT, sig TEXT, n INTEGER, tmin REAL, tmax REAL, ev INTEGER, "
                      "PRIMARY KEY (run, tag, sig));"
                      "CREATE TABLE kind_fam (run TEXT, tag TEXT, sig TEXT, fam TEXT, role TEXT, action TEXT, "
                      "fields TEXT, PRIMARY KEY (run, tag, sig)) WITHOUT ROWID;")
    for run, (st, kinds) in pulls.items():
        (ed / run).mkdir(parents=True, exist_ok=True)
        (ed / run / "node.json").write_text(json.dumps({"index": "main", "sourcetype": st}))
        for sig, n, read in kinds:
            con.execute("INSERT INTO kind VALUES (?, '', ?, ?, 0, 0, 0)", (run, sig, n))
            if read:
                con.execute("INSERT INTO kind_fam VALUES (?, '', ?, 'fam', '', '', '{}')", (run, sig))
    con.commit()
    con.close()


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "investigations"

    def test_empty_install(self):
        c = coverage(self.root, target=70)
        self.assertEqual(c["runs"], [])
        self.assertEqual(c["rolling"], {"events": 0, "parsed": 0, "share": None})
        self.assertEqual(c["unparsed"], [])
        self.assertEqual(c["target"], 70)
        (self.root / "no-graph").mkdir(parents=True)
        (self.root / "broken").mkdir()
        (self.root / "broken" / "graph.db").write_bytes(b"not a database")
        self.assertEqual(coverage(self.root)["runs"], [])

    def test_the_entity_mappers_pulls_count(self):
        """Spec R13: nothing new writes graph.db; what the mapper pulled and the families read is the coverage."""
        mapper(self.root, "m", {"seeds/01_x/raw/main__app": ("app", [("a", 30, True), ("b", 70, False)]),
                                "seeds/01_x/raw/main__fw": ("fw", [("c", 50, True)])})
        c = coverage(self.root)
        self.assertEqual([(r["inv"], r["run"], r["events"], r["parsed"]) for r in c["runs"]], [("m", "mapper", 150, 80)])
        self.assertEqual(c["unparsed"], [{"sourcetype": "app", "events": 70, "pseudonym": None}])
        graph(self.root, "old", [("r1", 1, [({"fw": 10}, 10)])])                # older investigations still count
        self.assertEqual(coverage(self.root)["rolling"]["events"], 160)

    def test_event_weighted(self):
        # a tiny fully parsed run must not outweigh a big unparsed one: 10/10 and 0/990 -> 1%, not 50%
        graph(self.root, "a", [("r1", 100, [({"fw": 10}, 10)])])
        graph(self.root, "b", [("r2", 200, [({"app": 600}, 0), ({"app": 390}, 0)])])
        c = coverage(self.root)
        self.assertEqual([(r["inv"], r["run"], r["events"], r["parsed"]) for r in c["runs"]],
                         [("b", "r2", 990, 0), ("a", "r1", 10, 10)])            # newest first
        self.assertEqual(c["runs"][1]["share"], 1.0)
        self.assertEqual(c["rolling"], {"events": 1000, "parsed": 10, "share": 0.01})

    def test_last_n(self):
        graph(self.root, "a", [(f"r{i}", i, [({"fw": 10}, 10 if i < 5 else 0)]) for i in range(8)])
        c = coverage(self.root, last_n=3)                                         # r7, r6, r5: all unparsed
        self.assertEqual([r["run"] for r in c["runs"]], ["r7", "r6", "r5"])
        self.assertEqual(c["rolling"]["share"], 0.0)

    def test_unparsed_ranking(self):
        graph(self.root, "a", [("r1", 1, [({"fw": 50, "app": 5}, 0), ({"fw": 500}, 500)]),
                               ("r2", 2, [({"app": 20, "win": 300}, 300, {"win": 300})])])
        c = coverage(self.root, pseudonyms={"app": "st-0002"})
        self.assertEqual([(u["sourcetype"], u["events"]) for u in c["unparsed"]], [("fw", 50), ("app", 25)])
        self.assertEqual(c["unparsed"][1]["pseudonym"], "st-0002")
        self.assertIsNone(c["unparsed"][0]["pseudonym"])

    def test_unparsed_shared_without_per_sourcetype_counts(self):
        graph(self.root, "a", [("r1", 1, [({"a": 30, "b": 10}, 20)])])         # windows from before the field
        self.assertEqual([(u["sourcetype"], u["events"]) for u in coverage(self.root)["unparsed"]],
                         [("a", 15), ("b", 5)])


if __name__ == "__main__":
    unittest.main()
