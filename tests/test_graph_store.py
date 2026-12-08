"""G1: the per-investigation facts store (graph.db)."""
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager.graph import entities, store  # noqa: E402
from voyager.graph.store import Fact  # noqa: E402


def fact(src, dst, count=1, first=100.0, last=200.0, rel="seen-with", st="fw"):
    return Fact(src=src, dst=dst, rel=rel, count=count, first=first, last=last, index="main", sourcetype=st,
                parser="generic", parser_version="1", excerpt="raw text")


IP, DOM, ACC = ("ip", "198.51.100.23"), ("domain", "cb.attacker.example"), ("account", "jdoe")
WINDOWS = {
    1: ({"n": 1, "earliest": 0, "latest": 100}, [fact(IP, DOM, 3, 10, 90), fact(IP, ACC, 1, 50, 50)]),
    2: ({"n": 2, "earliest": 100, "latest": 200}, [fact(IP, DOM, 2, 120, 180)]),
    3: ({"n": 3, "earliest": 200, "latest": 300}, [fact(IP, DOM, 5, 210, 290), fact(DOM, ACC, 1, 250, 250, st="px")]),
}


def content(st):
    ch = st.changes_since(0)
    ents = sorted((e["kind"], e["key"]) for e in ch["entities"])
    rels = sorted((tuple(r["src"]), tuple(r["dst"]), r["rel"], r["count"], r["first"], r["last"]) for r in ch["relations"])
    return ents, rels


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ingest(self, st, order, run="r1"):
        for n in order:
            w, facts = WINDOWS[n]
            st.ingest_window(run, w, "h", facts, {"events": len(facts)})

    def test_order_independent(self):
        a = store.open_store(self.dir / "a.db")
        b = store.open_store(self.dir / "b.db")
        self.ingest(a, [3, 2, 1])
        self.ingest(b, [1, 2, 3])
        self.assertEqual(content(a), content(b))
        a.close()
        b.close()

    def test_ingest_twice_is_idempotent(self):
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        self.ingest(st, [1, 2, 3])
        once = content(st)
        self.ingest(st, [2, 1])
        self.assertEqual(content(st), once)
        self.assertTrue(st.window_done("r1", 2))
        self.assertFalse(st.window_done("r1", 4))
        st.close()

    def test_totals_from_provenance(self):
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        self.ingest(st, [1, 2, 3])
        rel = [r for r in st.changes_since(0)["relations"] if tuple(r["dst"]) == DOM][0]
        self.assertEqual((rel["count"], rel["first"], rel["last"]), (10, 10, 290))
        self.assertEqual(len(st.provenance(rel["id"])), 3)
        st.close()

    def test_repeat_run_counts_once(self):
        """The same search run again, or over a wider range, finds the same events: counts don't add up across
        searches (the most any one search saw), times still span all of them."""
        from voyager.graph import export, view
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        self.ingest(st, [1, 2, 3], run="r1")                 # IP-DOM: 3 + 2 + 5 = 10
        self.ingest(st, [1, 2, 3], run="r2")                 # the same transform again
        st.ingest_window("r3", {"n": 1, "earliest": 0, "latest": 300}, "h",   # one wide window, 2 more events
                         [fact(IP, DOM, 12, 5, 295)], {"events": 12})
        rel = [r for r in st.changes_since(0)["relations"] if tuple(r["dst"]) == DOM and tuple(r["src"]) == IP][0]
        self.assertEqual((rel["count"], rel["first"], rel["last"]), (12, 5, 295))
        self.assertEqual({(n["key"], n["count"]) for n in st.neighbours(*IP) if n["kind"] == "domain"}, {(DOM[1], 12)})
        self.assertEqual({r["count"] for r in export.export_graph(st)["relations"] if r["dst"] == list(DOM)}, {12})
        self.assertEqual(view.feed(st, 0)["relations"], st.changes_since(0)["relations"])
        st.close()

    def test_reverse_seen_with_is_one_relation(self):
        """A machine's second step finds the first step's seed from the other side: one relation, not two."""
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        st.ingest_window("r1", {"n": 1, "earliest": 0, "latest": 100}, "h1", [fact(IP, DOM, 4, 10, 90)], {})
        st.ingest_window("r1", {"n": 2, "earliest": 0, "latest": 100}, "h2", [fact(DOM, IP, 4, 10, 95)], {})
        rels = st.changes_since(0)["relations"]
        self.assertEqual([(tuple(r["src"]), tuple(r["dst"]), r["count"], r["last"]) for r in rels], [(IP, DOM, 4, 95)])
        st.ingest_window("r1", {"n": 3, "earliest": 0, "latest": 100}, "h3",
                         [fact(DOM, IP, 1, 10, 95, rel="on-host")], {})      # other relation kinds keep direction
        self.assertEqual(len(st.changes_since(0)["relations"]), 2)
        st.close()

    def test_changes_since(self):
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        self.ingest(st, [1])
        v = st.version()
        self.assertEqual(st.changes_since(v), {"version": v, "entities": [], "relations": []})
        self.ingest(st, [3])
        ch = st.changes_since(v)
        self.assertGreater(ch["version"], v)
        self.assertEqual(ch["entities"], [])                # all three entities came with window 1
        self.assertEqual({tuple(r["dst"]) for r in ch["relations"]}, {DOM, ACC})
        st.close()

    def test_reader_during_commit(self):
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        self.ingest(st, [1])
        before = content(st)
        go, done = threading.Event(), threading.Event()

        def slow_facts():
            yield fact(IP, DOM, 7)
            go.set()
            done.wait(5)
            yield fact(IP, ACC, 7)

        def writer():
            w = store.open_store(self.dir / "g.db")
            w.ingest_window("r2", {"n": 1, "earliest": 0, "latest": 1}, "h", slow_facts(), {})
            w.close()

        t = threading.Thread(target=writer)
        t.start()
        self.assertTrue(go.wait(5))
        reader = store.open_store(self.dir / "g.db")
        self.assertEqual(content(reader), before)       # the half-written window is invisible
        done.set()
        t.join(10)
        self.assertNotEqual(content(reader), before)
        reader.close()
        st.close()

    def test_neighbours_paged(self):
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        facts = [fact(IP, ("ip", f"10.0.0.{i}"), count=i + 1) for i in range(120)]
        st.ingest_window("r1", {"n": 1, "earliest": 0, "latest": 1}, "h", facts, {})
        seen = []
        for off in range(0, 120, 50):
            seen += [n["key"] for n in st.neighbours(*IP, "ip", off, 50)]
        self.assertEqual(sorted(seen), sorted(f"10.0.0.{i}" for i in range(120)))
        self.assertEqual(st.node(*IP)["degree"], 120)
        self.assertIsNone(st.node("ip", "192.0.2.1"))
        st.close()

    def test_newer_schema_refused(self):
        st = store.open_store(self.dir / "g.db")
        self.addCleanup(st.close)
        st.close()
        db = sqlite3.connect(self.dir / "g.db")
        db.execute("UPDATE meta SET v=? WHERE k='schema_version'", (str(store.SCHEMA_VERSION + 1),))
        db.commit()
        db.close()
        with self.assertRaises(store.StoreVersionError):
            store.open_store(self.dir / "g.db")

    def test_canonical(self):
        c = entities.canonical
        for kind, raw, want in [
            ("domain", "EXAMPLE.com.", "example.com"), ("host", " WS-01 ", "ws-01"),
            ("ip", "198.51.100.023", None), ("ip", "198.51.100.23", "198.51.100.23"),
            ("ip", "2001:DB8::0:1", "2001:db8::1"), ("cidr", "10.1.2.3/16", "10.1.0.0/16"),
            ("account", "DOM\\User", "dom\\user"), ("email", "A.B@Example.COM", "a.b@example.com"),
            ("url", "HTTP://Example.COM/Path?q=A", "http://example.com/Path?q=A"), ("url", "not a url", None),
            ("hash", "G" * 40, None), ("hash", "A" * 40, "a" * 40), ("domain", "", None),
        ]:
            self.assertEqual(c(kind, raw), want, (kind, raw))
        with self.assertRaises(ValueError):
            c("planet", "x")


if __name__ == "__main__":
    unittest.main()
